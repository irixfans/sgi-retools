//! sgi-check: does each translated routine behave like the original?

mod check;
mod emu;
mod unit;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use check::{Extra, Image, Verdict, check};

const USAGE: &str = "usage: sgi-check --work DIR --code-map FILE --load FILE=0xADDR [--load ...] [--runtime lib.rs] [--registers registers.rs] [--cases N] [--jobs N] [--routines FILE] [--calls FILE]";
/// Names below this matcher confidence are not used, as in the decompile stage.
const MIN_CONFIDENCE: u32 = 65;

#[derive(serde::Deserialize)]
struct CodeMap {
    functions: Vec<Function>,
}

#[derive(serde::Deserialize)]
struct Function {
    address: Address,
    size: String,
    name: Option<String>,
    confidence: Option<u32>,
}

#[derive(serde::Deserialize)]
struct Address {
    address: String,
}

fn hex(text: &str) -> Result<u32> {
    let digits = text.strip_prefix("0x").with_context(|| format!("not a hex number: {text}"))?;
    Ok(u64::from_str_radix(digits, 16)? as u32)
}

fn image(code_map: &str, segments: Vec<(u32, Vec<u8>)>) -> Result<Image> {
    let map: CodeMap = serde_json::from_str(code_map).context("code map")?;
    let mut uses: HashMap<&str, usize> = HashMap::new();
    map.functions.iter().filter_map(|f| f.name.as_deref()).for_each(|n| *uses.entry(n).or_default() += 1);
    let (mut routines, mut names) = (HashMap::new(), HashMap::new());
    for f in &map.functions {
        let address = hex(&f.address.address)?;
        let name = f
            .name
            .as_deref()
            .filter(|n| f.confidence.unwrap_or(0) >= MIN_CONFIDENCE && uses[n] == 1)
            .map_or_else(|| format!("fn_{address:x}"), str::to_owned);
        routines.insert(name.clone(), (address, hex(&f.size)?));
        names.insert(address, name);
    }
    Ok(Image { segments, routines, names, recorded: HashMap::new() })
}

/// Each loaded routine's address and bytes, a line apiece.
fn watch_list(image: &Image) -> String {
    let mut addresses: Vec<_> = image.routines.values().collect();
    addresses.sort_unstable();
    let mut out = String::new();
    for &&(address, size) in &addresses {
        let found = image.segments.iter().find_map(|(base, bytes)| {
            let start = address.checked_sub(*base)? as usize;
            bytes.get(start..start + size as usize)
        });
        if let Some(bytes) = found {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            out += &format!("{address:#010x} {hex}\n");
        }
    }
    out
}

fn main() -> Result<()> {
    let (mut work, mut code_map, mut segments) = (None, None, Vec::new());
    let (mut runtime, mut registers, mut routines, mut calls) = (None, None, None, None);
    let (mut cases, mut jobs) = (16, std::thread::available_parallelism()?.get().min(16));
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().context(USAGE)?;
        match flag.as_str() {
            "--work" => work = Some(PathBuf::from(value)),
            "--code-map" => code_map = Some(value),
            "--load" => {
                let (file, at) = value.rsplit_once('=').context(USAGE)?;
                segments.push((hex(at)?, std::fs::read(file).with_context(|| format!("cannot read {file}"))?));
            }
            "--runtime" => runtime = Some(PathBuf::from(value)),
            "--registers" => registers = Some(PathBuf::from(value)),
            "--routines" => routines = Some(PathBuf::from(value)),
            "--calls" => calls = Some(PathBuf::from(value)),
            "--cases" => cases = value.parse()?,
            "--jobs" => jobs = value.parse()?,
            _ => bail!("{USAGE}"),
        }
    }
    let (work, code_map) = (work.context(USAGE)?, code_map.context(USAGE)?);
    let mut image = image(&std::fs::read_to_string(&code_map).with_context(|| format!("cannot read {code_map}"))?, segments)?;
    if let Some(file) = routines {
        // the recorder's watch list: nothing is checked
        std::fs::write(file, watch_list(&image))?;
        return Ok(());
    }
    if let Some(file) = calls {
        let text = std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?;
        for line in text.lines() {
            let call: emu::Recorded = serde_json::from_str(line).context("recorded call")?;
            image.recorded.entry(call.routine).or_default().push(call);
        }
    }
    let mut units = Vec::new();
    for entry in std::fs::read_dir(work.join("rust"))? {
        let path = entry?.path();
        let typed = path.with_file_name(format!("{}.typed", path.file_name().unwrap_or_default().to_string_lossy())).exists();
        let address = path.file_stem().and_then(|s| s.to_str()?.strip_prefix("r_")).and_then(|s| u64::from_str_radix(s, 16).ok());
        if let (Some(address), true, Some("rs")) = (address, typed, path.extension().and_then(|e| e.to_str())) {
            units.push((address as u32, path));
        }
    }
    units.sort();
    let out = work.join("check");
    std::fs::create_dir_all(&out)?;
    let extra = Extra::build(runtime.as_deref(), registers.as_deref(), &out)?;
    let next = AtomicUsize::new(0);
    let verdicts = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs)
            .map(|worker| {
                let (units, image, extra, next, dir) = (&units, &image, &extra, &next, out.join(format!("job{worker}")));
                scope.spawn(move || -> Result<Vec<(String, Verdict)>> {
                    std::fs::create_dir_all(&dir)?;
                    let mut done = Vec::new();
                    while let Some((address, path)) = units.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let verdict = check(path, *address, image, extra, cases, &dir).unwrap_or_else(|e| Verdict::Unchecked(format!("{e:#}")));
                        done.push((format!("{address:#010x}"), verdict));
                    }
                    std::fs::remove_dir_all(&dir)?;
                    Ok(done)
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("a checker thread panicked")).collect::<Result<Vec<_>>>()
    })?;
    let verdicts: BTreeMap<String, Verdict> = verdicts.into_iter().flatten().collect();
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&verdicts)?)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for verdict in verdicts.values() {
        *counts.entry(match verdict {
            Verdict::Pass => "pass".into(),
            Verdict::PassRecorded => "pass, recorded calls included".into(),
            Verdict::Differs(c) => format!("differs: {c}"),
            Verdict::Unchecked(c) => format!("unchecked: {c}"),
        })
        .or_default() += 1;
    }
    for (cause, n) in &counts {
        println!("{n:6}  {cause}");
    }
    println!("{:6}  routines", verdicts.len());
    Ok(())
}
