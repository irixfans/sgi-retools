//! Stage 3: a second look at each routine. m2c decompiles it again from the instructions, and the loads, stores
//! and calls of the instructions are counted against what each decompiler's C keeps.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::asm::{self, Image};
use crate::config;
use crate::counts::{self, Counts};
use crate::facts::{Facts, parse_hex};

#[derive(Deserialize)]
struct Manifest {
    segments: Vec<Segment>,
}

#[derive(Deserialize)]
struct Segment {
    /// Absent for a flat image, whose regions carry the addresses.
    load: Option<String>,
    file: String,
    #[serde(default)]
    regions: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    address: String,
    /// Null for a zero region, which has no bytes in the file.
    offset: Option<String>,
    length: String,
}

/// The unpacked image, and each segment's file and load address.
pub(crate) fn load_image(unpack: &Path, image: &str) -> Result<(Image, Vec<(String, u64)>)> {
    let path = unpack.join(format!("{image}.prom.json"));
    let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}; run `ghidra` first", path.display()))?;
    let manifest: Manifest = serde_json::from_str(&text)?;
    let (mut spans, mut files) = (Vec::new(), Vec::new());
    for segment in manifest.segments {
        let bytes = std::fs::read(unpack.join(&segment.file))?;
        let first = segment.load.as_deref().or_else(|| segment.regions.first().map(|r| r.address.as_str()));
        let load = parse_hex(first.context("segment has no address")?)?;
        files.push((segment.file, load));
        if segment.regions.is_empty() {
            spans.push((load, bytes));
            continue;
        }
        // Regions say where each part of the file runs; rodata and data are not where the offsets suggest.
        for r in segment.regions {
            let Some(offset) = &r.offset else { continue };
            let (offset, length) = (parse_hex(offset)? as usize, parse_hex(&r.length)? as usize);
            let part = bytes.get(offset..(offset + length).min(bytes.len())).context("region outside its segment")?;
            spans.push((parse_hex(&r.address)?, part.to_vec()));
        }
    }
    Ok((Image { spans }, files))
}

/// Gives a segment unpacked with no address, or an ELF payload unpacked whole, the regions another manifest
/// of the same image has for it.
pub(crate) fn place_segments(unpacked: &Path, known: &str) -> Result<()> {
    let mut manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(unpacked)?)?;
    let known: serde_json::Value = serde_json::from_str(known)?;
    let bare = |s: &serde_json::Value| s["regions"].as_array().is_none_or(Vec::is_empty);
    let unplaced = |s: &serde_json::Value| bare(s) && (s["load"].is_null() || s["format"] == "elf");
    let segments = manifest["segments"].as_array_mut().context("manifest has no segments")?;
    if !segments.iter().any(unplaced) {
        return Ok(());
    }
    if manifest["identity"]["sha256"] != known["identity"]["sha256"] {
        bail!("{} is not the image chips placed", unpacked.display());
    }
    for segment in manifest["segments"].as_array_mut().context("manifest has no segments")?.iter_mut().filter(|s| unplaced(s)) {
        let same = known["segments"].as_array().and_then(|all| all.iter().find(|k| k["file"] == segment["file"]));
        let regions = same.map(|k| k["regions"].clone()).filter(|r| r.as_array().is_some_and(|r| !r.is_empty()));
        match regions {
            Some(regions) => segment["regions"] = regions,
            None if segment["load"].is_null() => bail!("no address is known for segment {}", segment["file"]),
            None => {}
        }
    }
    std::fs::write(unpacked, serde_json::to_string_pretty(&manifest)?)?;
    Ok(())
}

/// Copies the segments to `out` with jumps into a routine's own uncached alias falling through. Running that
/// code uncached while it rewrites the TLB is left to whoever uses the rewritten units.
pub(crate) fn fall_through_alias_jumps(unpack: &Path, out: &Path, image: &str) -> Result<Vec<u64>> {
    let listing = format!("{image}.prom.json");
    let listing_in = unpack.join(&listing);
    let mut raw: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&listing_in)?)?;
    let manifest: Manifest = serde_json::from_value(raw.clone())?;
    let mut patched = Vec::new();
    for (index, segment) in manifest.segments.into_iter().enumerate() {
        let path = unpack.join(&segment.file);
        let mut bytes = std::fs::read(&path)?;
        let mut regions = Vec::new();
        for r in &segment.regions {
            let Some(offset) = &r.offset else { continue };
            regions.push((parse_hex(&r.address)?, parse_hex(offset)? as usize, parse_hex(&r.length)? as usize));
        }
        if regions.is_empty() {
            regions.push((parse_hex(segment.load.as_deref().context("segment has no address")?)?, 0, bytes.len()));
        }
        let before = patched.len();
        for (address, offset, length) in regions {
            let end = (offset + length).min(bytes.len());
            let part = bytes.get_mut(offset..end).context("region outside its segment")?;
            patched.extend(asm::fall_through_alias_jumps(part, address));
        }
        if patched.len() > before {
            // the importer refuses a segment whose hash differs from the manifest's
            raw["segments"][index]["sha256"] = format!("{:x}", Sha256::digest(&bytes)).into();
        }
        let copy = out.join(&segment.file);
        std::fs::create_dir_all(copy.parent().context("segment file has no directory")?)?;
        std::fs::write(copy, bytes)?;
    }
    std::fs::write(out.join(listing), serde_json::to_string_pretty(&raw)?)?;
    Ok(patched)
}

/// m2c's verdict on one routine and the line that says why.
fn verdict(exit: i32, c: &str, err: &str) -> (&'static str, String) {
    let line = |text: &str, found: &dyn Fn(&str) -> bool| text.lines().map(str::trim).find(|l| found(l)).map(str::to_owned);
    if exit == 124 {
        return ("crash", "time limit".to_owned());
    }
    if err.contains("Traceback") {
        return ("crash", err.trim().lines().last().unwrap_or_default().to_owned());
    }
    if c.contains("Decompilation failure") || exit != 0 {
        let why = c.lines().chain(err.lines()).map(str::trim).skip_while(|l| !l.contains("Decompilation failure")).skip(1);
        return ("refused", why.into_iter().find(|l| !matches!(*l, "" | "/*" | "*/")).map_or_else(|| format!("exit {exit}"), str::to_owned));
    }
    let marked = |l: &str| l.contains("M2C_ERROR") || l.contains("Read from unset register") || l.starts_with("// Error:");
    line(c, &marked).map_or(("clean", String::new()), |l| ("error", l))
}

#[derive(Serialize)]
struct Row {
    address: String,
    name: String,
    size: u64,
    m2c: &'static str,
    message: String,
    asm: Counts,
    ghidra: Option<Counts>,
    /// What Ghidra's C has fewer of than the instructions.
    ghidra_dropped: Vec<&'static str>,
    m2c_c: Option<Counts>,
    m2c_dropped: Vec<&'static str>,
}

fn re_run(retools: &Path, work: &Path, m2c: &Path, script: &str) -> Result<()> {
    let status = Command::new(retools.join("tools/re-run"))
        .arg("--no-prune-images")
        .arg("--workspace")
        .arg(work)
        .arg("--sibling")
        .arg(format!("m2c={}", m2c.display()))
        .args(["--", "sh", "-euc", script])
        .stdout(Stdio::inherit())
        .status()?;
    if !status.success() {
        bail!("re-run failed: {status}");
    }
    Ok(())
}

pub struct Options {
    pub retools: PathBuf,
    pub m2c: PathBuf,
    pub work: PathBuf,
    pub cpus: usize,
}

pub fn run(image: &config::Image, facts: &Facts, options: &Options) -> Result<()> {
    let Options { retools, m2c, work, cpus } = options;
    let n64 = image.abi == "n64";
    let (bytes, files) = load_image(&work.join("unpack"), &image.image)?;
    let out = work.join("m2c");
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    for sub in ["asm", "c"] {
        std::fs::create_dir_all(out.join(sub))?;
    }
    let registers = if n64 { "n32" } else { "32" };
    let disassemble: String = files
        .iter()
        .map(|(file, load)| {
            format!("mips64-linux-gnuabi64-objdump -D -z -b binary -m mips:10000 -EB --adjust-vma={load:#x} -M gpr-names={registers},cp0-names=numeric 'unpack/{file}' >> m2c/listing.txt\n")
        })
        .collect();
    re_run(retools, work, m2c, &disassemble)?;
    let listing = asm::parse_listing(&std::fs::read_to_string(out.join("listing.txt"))?);

    let entries: BTreeMap<u64, String> = facts.routines.iter().map(|r| (r.address, r.name.clone())).collect();
    let gp = if n64 { asm::find_gp(&bytes) } else { None };
    let context = asm::Context { image: &bytes, listing: &listing, entries: &entries, gp, n64 };
    let mut jobs = String::new();
    for r in &facts.routines {
        if let Some(text) = asm::routine(&context, r.address, r.size) {
            std::fs::write(out.join(format!("asm/{:#x}.s", r.address)), text)?;
            jobs += &format!("{:#x} {}\n", r.address, r.name);
        }
    }
    std::fs::write(out.join("jobs"), jobs)?;
    let target = if n64 { "mipsn32" } else { "mips-ido-c" };
    std::fs::write(
        out.join("one.sh"),
        format!("s=0; timeout 120 python3 /siblings/m2c/m2c.py -t {target} --function=\"$2\" asm/$1.s >c/$1.c 2>c/$1.err || s=$?; echo $s >c/$1.rc\n"),
    )?;
    re_run(retools, work, m2c, &format!("cd m2c; xargs -P {cpus} -n 2 sh one.sh < jobs"))?;

    let names: HashSet<&str> = facts.routines.iter().map(|r| r.name.as_str()).collect();
    let starts: HashSet<u64> = entries.keys().copied().collect();
    let count = |path: PathBuf| std::fs::read_to_string(path).ok().and_then(|c| counts::c_counts(&c, &names).ok());
    let mut rows = Vec::new();
    for r in &facts.routines {
        let words: Vec<u32> = (r.address..r.address + r.size).step_by(4).map_while(|a| bytes.word(a)).collect();
        let asm = counts::asm_counts(&words, r.address, n64, &starts);
        let read = |suffix| std::fs::read_to_string(out.join(format!("c/{:#x}.{suffix}", r.address))).unwrap_or_default();
        let (m2c, message) = match read("rc").trim().parse() {
            Ok(exit) => verdict(exit, &read("c"), &read("err")),
            Err(_) => ("skipped", "not in the image".to_owned()),
        };
        let ghidra = count(work.join(format!("ghidra/c/{:#x}.c", r.address)));
        let m2c_c = matches!(m2c, "clean" | "error").then(|| count(out.join(format!("c/{:#x}.c", r.address)))).flatten();
        let dropped = |c: Option<Counts>| c.map_or_else(Vec::new, |c| counts::dropped(asm, c));
        rows.push(Row {
            address: format!("{:#x}", r.address),
            name: r.name.clone(),
            size: r.size,
            m2c,
            message,
            asm,
            ghidra,
            ghidra_dropped: dropped(ghidra),
            m2c_c,
            m2c_dropped: dropped(m2c_c),
        });
    }

    let mut summary: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows {
        *summary.entry(format!("m2c {}", row.m2c)).or_default() += 1;
        *summary.entry(if row.ghidra.is_some() { "ghidra counted" } else { "ghidra not counted" }.to_owned()).or_default() += 1;
        for kind in &row.ghidra_dropped {
            *summary.entry(format!("ghidra dropped {kind}")).or_default() += 1;
            if row.m2c_c.is_some() && !row.m2c_dropped.contains(kind) {
                *summary.entry(format!("ghidra dropped {kind}, m2c kept them")).or_default() += 1;
            }
        }
        if !row.ghidra_dropped.is_empty() {
            *summary.entry("ghidra flagged".to_owned()).or_default() += 1;
        }
    }
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&json!({"summary": summary, "routines": rows}))?)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_elf_payload_takes_the_known_regions_and_its_zero_region_has_no_bytes() {
        let manifest = |regions: &str| {
            format!(r#"{{"identity":{{"sha256":"a"}},"segments":[{{"file":"segments/elf.bin","load":"0x1000","format":"elf","regions":{regions}}}]}}"#)
        };
        let dir = std::env::temp_dir().join(format!("sgi-place-elf-{}.d", std::process::id()));
        std::fs::create_dir_all(dir.join("segments")).unwrap();
        std::fs::write(dir.join("segments/elf.bin"), [7; 16]).unwrap();
        let path = dir.join("p.prom.json");
        std::fs::write(&path, manifest("[]")).unwrap();
        let known = manifest(r#"[{"address":"0x1000","offset":"0x0","length":"0x10","kind":"code"},{"address":"0x1010","offset":null,"length":"0x20","kind":"zero"}]"#);
        place_segments(&path, &known).unwrap();
        assert_eq!(load_image(&dir, "p").unwrap().0.spans, vec![(0x1000, vec![7; 16])]);
        assert!(fall_through_alias_jumps(&dir, &dir.join("out"), "p").unwrap().is_empty());
        assert!(std::fs::read_to_string(&path).unwrap().contains("zero"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_flat_segment_takes_the_regions_known_for_the_same_image() {
        let manifest = |sha: &str, regions: &str| {
            format!(r#"{{"identity":{{"sha256":"{sha}"}},"segments":[{{"file":"segments/image.bin","load":null,"regions":{regions}}}]}}"#)
        };
        let path = std::env::temp_dir().join(format!("sgi-place-{}.json", std::process::id()));
        std::fs::write(&path, manifest("a", "[]")).unwrap();
        let known = manifest("a", r#"[{"address":"0xbfc00000","offset":"0x0","length":"0x10"}]"#);
        place_segments(&path, &known).unwrap();
        let dir = path.with_extension("d");
        std::fs::create_dir_all(dir.join("segments")).unwrap();
        std::fs::copy(&path, dir.join("p.prom.json")).unwrap();
        std::fs::write(dir.join("segments/image.bin"), [0; 16]).unwrap();
        assert_eq!(load_image(&dir, "p").unwrap().1[0].1, 0xbfc0_0000);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("0xbfc00000"));
        std::fs::write(&path, manifest("b", "[]")).unwrap();
        assert!(place_segments(&path, &known).is_err());
        std::fs::remove_file(path).unwrap();
    }

    use super::*;

    #[test]
    fn the_image_is_read_through_its_regions() {
        let dir = std::env::temp_dir().join(format!("sgi-second-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("s.bin"), [1, 2, 3, 4, 0, 0, 5, 6]).unwrap();
        let manifest = r#"{"segments":[{"load":"0x1000","file":"s.bin","regions":[
            {"address":"0x1000","offset":"0x0","length":"0x4"},{"address":"0x1004","offset":"0x6","length":"0x2"}]}]}"#;
        std::fs::write(dir.join("p.prom.json"), manifest).unwrap();
        let (image, files) = load_image(&dir, "p").unwrap();
        assert_eq!(image.read(0x1004, 2), Some(&[5u8, 6][..]));
        assert_eq!(files, [("s.bin".to_owned(), 0x1000)]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verdicts_tell_refusals_and_crashes_from_marked_c() {
        assert_eq!(verdict(0, "void f(void) {}", "").0, "clean");
        assert_eq!(verdict(0, "x = M2C_ERROR(/* why */);", "").0, "error");
        assert_eq!(verdict(1, "/*\nDecompilation failure:\n\nbad instruction\n*/", ""), ("refused", "bad instruction".to_owned()));
        assert_eq!(verdict(1, "", "Traceback (most recent call last):\nKeyError: 1\n"), ("crash", "KeyError: 1".to_owned()));
        assert_eq!(verdict(124, "", "").0, "crash");
    }
}
