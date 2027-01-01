//! Stage 1 facts, read from chips at the pinned commit.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;

use crate::config::Image;

/// Names below this matcher confidence are left as `fn_<address>`.
const MIN_CONFIDENCE: u32 = 65;

#[derive(Debug, Clone, PartialEq)]
pub struct Routine {
    pub address: u64,
    pub size: u64,
    /// The chips name when it is confident, with the address added if another routine shares it, else `fn_<address>`.
    pub name: String,
    pub prototype: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Datum {
    pub address: Address,
    #[serde(rename = "type")]
    pub ty: String,
    pub name: String,
    pub size: Option<String>,
}

#[derive(Debug, Default)]
pub struct Facts {
    pub routines: Vec<Routine>,
    pub delay_entries: Vec<Routine>,
    pub tails: BTreeMap<u64, u64>,
    pub data: Vec<Datum>,
    /// The image's C type header, when chips has one.
    pub types: Option<String>,
    /// chips' manifest of the image, which knows where the bytes of a flat image run.
    pub manifest: Option<String>,
}

#[derive(Deserialize)]
struct CodeMap {
    functions: Vec<Entry>,
    #[serde(default)]
    data: Vec<Datum>,
}

#[derive(Deserialize)]
struct Entry {
    address: Address,
    size: String,
    kind: Option<String>,
    name: Option<String>,
    confidence: Option<u32>,
    prototype: Option<String>,
    /// Where it runs, when that is not where its bytes sit.
    link_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Address {
    pub address: String,
}

pub fn parse_hex(text: &str) -> Result<u64> {
    let digits = text.strip_prefix("0x").with_context(|| format!("not a hex number: {text}"))?;
    u64::from_str_radix(digits, 16).with_context(|| format!("not a hex number: {text}"))
}

/// Facts with their addresses as the code has them. A 64-bit CPU holds one in the 32-bit segments sign-extended;
/// chips may give only its low half.
pub fn placed(image: &Image, text: String) -> Result<String> {
    const KSEG1: u64 = 0xffff_ffff_a000_0000;
    fn walk(value: &mut Value, image: &Image) {
        match value {
            Value::Object(fields) => {
                for (key, v) in fields {
                    match v {
                        Value::String(s) if matches!(key.as_str(), "address" | "link_address" | "load" | "entry") => {
                            let Ok(a) = parse_hex(s) else { continue };
                            let a = if a >> 31 == 1 { a | 0xffff_ffff_0000_0000 } else { a };
                            *s = format!("{:#x}", if image.cached && a >> 29 == KSEG1 >> 29 { a ^ 0x2000_0000 } else { a });
                        }
                        _ => walk(v, image),
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| walk(v, image)),
            _ => {}
        }
    }
    if image.abi != "n64" {
        return Ok(text);
    }
    let mut value = serde_json::from_str(&text)?;
    walk(&mut value, image);
    Ok(value.to_string())
}

/// The engine's `[[symbol]]` rules: each datum, a datum inside another left to the outer one.
pub fn symbol_rules(data: &[Datum], routines: &[Routine]) -> Result<String> {
    let mut rows = Vec::new();
    for d in data {
        // a datum of unknown size is only its first byte
        let size = d.size.as_deref().map(parse_hex).transpose()?.unwrap_or(1).max(1);
        rows.push((parse_hex(&d.address.address)?, size));
    }
    rows.sort_by_key(|&(start, size)| (start, u64::MAX - size));
    let (mut out, mut end) = ("format = 1\n".to_owned(), 0);
    for (start, size) in rows {
        if start >= end {
            out += &format!("\n[[symbol]]\nstart = \"{start:#x}\"\nsize = \"{size:#x}\"\n");
            end = start.saturating_add(size);
        }
    }
    out += "\n[code]\n";
    for r in routines {
        out += &format!("\"{:#x}\" = \"{}\"\n", r.address, r.name);
    }
    Ok(out)
}

/// Parse a chips `*.code.json` into routines sorted by address. Overlapping routines are a facts error.
pub fn parse_code_map(text: &str) -> Result<Facts> {
    let map: CodeMap = serde_json::from_str(text)?;
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for name in map.functions.iter().filter_map(|f| f.name.as_deref()) {
        *uses.entry(name).or_default() += 1;
    }
    let mut routines = Vec::new();
    let mut tails = BTreeMap::new();
    for f in &map.functions {
        let address = parse_hex(f.link_address.as_ref().unwrap_or(&f.address.address))?;
        let size = parse_hex(&f.size)?;
        if size == 0 {
            continue;
        }
        if f.kind.as_deref() == Some("tail") {
            tails.insert(address, size);
            continue;
        }
        // an image holding two programs has two of each library routine
        let name = match f.name.as_deref().filter(|n| f.confidence.unwrap_or(0) >= MIN_CONFIDENCE && is_identifier(n)) {
            Some(n) if uses[n] == 1 => n.to_owned(),
            Some(n) => format!("{n}_{address:x}"),
            None => format!("fn_{address:x}"),
        };
        routines.push(Routine { address, size, name, prototype: f.prototype.clone() });
    }
    routines.sort_by_key(|r| r.address);
    let mut end = 0;
    let mut delay_entries = Vec::new();
    // a second entry at a return's delay slot shares that instruction, which Ghidra cannot give two routines
    routines.retain(|r| {
        let shared = r.address + 4 == end;
        if shared {
            if r.size == 4 {
                delay_entries.push(r.clone());
            } else {
                eprintln!("no routine for {} at {:#x}: it is the delay slot of the routine before", r.name, r.address);
            }
        } else {
            end = r.address + r.size;
        }
        !shared
    });
    for pair in routines.windows(2) {
        if pair[0].address + pair[0].size > pair[1].address {
            bail!("chips routines overlap: {} at {:#x} and {} at {:#x}", pair[0].name, pair[0].address, pair[1].name, pair[1].address);
        }
    }
    Ok(Facts { routines, delay_entries, tails, data: map.data, ..Facts::default() })
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A file of the chips repository as it is at `pin`, or None when that commit does not have it.
fn show(chips: &Path, pin: &str, path: &str) -> Result<Option<String>> {
    let spec = format!("{pin}:{path}");
    let out = Command::new("git").arg("-C").arg(chips).args(["show", &spec]).output()?;
    if out.status.success() {
        return Ok(Some(String::from_utf8(out.stdout)?));
    }
    let known = Command::new("git").arg("-C").arg(chips).args(["cat-file", "-e", &format!("{pin}^{{commit}}")]).status()?;
    if !known.success() {
        bail!("{} does not have the pinned commit {pin}; fetch it", chips.display());
    }
    Ok(None)
}

/// Ghidra and the units already have `undefined4` and `undefined8`. Declared again, Ghidra renames every use
/// to `undefined4_conflict`, which no unit defines.
fn own_types(header: &str) -> String {
    let declared = |l: &&str| l.starts_with("typedef ") && (l.ends_with(" undefined4;") || l.ends_with(" undefined8;"));
    header.split_inclusive('\n').filter(|l| !declared(&l.trim_end())).collect()
}

#[derive(Deserialize)]
struct HeldOut {
    address: String,
    prototype: String,
}

/// promkit keeps a tenth of the prototypes it takes from source out of the code file, to score its own
/// inference against. They are facts all the same.
fn restore_held_out(routines: &mut [Routine], text: &str) -> Result<()> {
    let rows: Vec<HeldOut> = serde_json::from_str(text)?;
    for row in rows {
        let address = parse_hex(&row.address)?;
        if let Ok(i) = routines.binary_search_by_key(&address, |r| r.address) {
            routines[i].prototype.get_or_insert(row.prototype);
        }
    }
    Ok(())
}

/// The facts of one image: `map` is the chips path without its `.code.json` suffix.
pub fn load(chips: &Path, pin: &str, map: &str, image: &Image) -> Result<Facts> {
    let code = placed(image, show(chips, pin, &format!("{map}.code.json"))?.with_context(|| format!("chips at {pin} has no {map}.code.json"))?)?;
    let mut facts = parse_code_map(&code)?;
    if let Some(held) = show(chips, pin, &format!("{map}.heldout.json"))? {
        restore_held_out(&mut facts.routines, &placed(image, held)?)?;
    }
    facts.manifest = show(chips, pin, &format!("{map}.prom.json"))?;
    facts.types = show(chips, pin, &format!("{map}.types.h"))?.map(|t| own_types(&t));
    Ok(facts)
}

/// The same from the directory a `promkit build` wrote, which names its files after the image.
pub fn load_built(dir: &Path, map: &str, image: &Image) -> Result<Facts> {
    let stem = Path::new(map).file_name().with_context(|| format!("no file name in {map}"))?.to_string_lossy();
    let code = dir.join(format!("{stem}.code.json"));
    let text = std::fs::read_to_string(&code).with_context(|| format!("cannot read {}", code.display()))?;
    let mut facts = parse_code_map(&placed(image, text)?)?;
    match std::fs::read_to_string(dir.join(format!("{stem}.heldout.json"))) {
        Ok(held) => restore_held_out(&mut facts.routines, &placed(image, held)?)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    facts.types = match std::fs::read_to_string(dir.join(format!("{stem}.types.h"))) {
        Ok(types) => Some(own_types(&types)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    facts.manifest = std::fs::read_to_string(dir.join(format!("{stem}.prom.json"))).ok();
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_out_prototype_is_put_back() {
        let routine = |address, prototype: Option<&str>| Routine { address, size: 4, name: "f".into(), prototype: prototype.map(String::from) };
        let mut routines = [routine(0x10, None), routine(0x20, Some("void g(void)"))];
        let held = r#"[{"address":"0x10","name":"f","prototype":"int f(int a)"},{"address":"0x20","name":"g","prototype":"int g(void)"}]"#;
        restore_held_out(&mut routines, held).unwrap();
        assert_eq!(routines.map(|r| r.prototype.unwrap()), ["int f(int a)", "void g(void)"]);
    }

    #[test]
    fn a_header_loses_the_types_ghidra_already_has() {
        let header = "typedef unsigned int undefined4;\ntypedef unsigned long long undefined8;\ntypedef int t;\n";
        assert_eq!(own_types(header), "typedef int t;\n");
    }

    #[test]
    fn data_rows_become_symbol_rules_without_the_nested_ones() {
        let at = |a: &str, size: Option<&str>| Datum {
            address: Address { address: a.into() },
            ty: "char".into(),
            name: "n".into(),
            size: size.map(str::to_owned),
        };
        let rules = symbol_rules(&[at("0x1010", None), at("0x1004", Some("0x2")), at("0x1000", Some("0x8"))], &[Routine { address: 0x2000, size: 4, name: "go".into(), prototype: None }]).unwrap();
        assert_eq!(rules, "format = 1\n\n[[symbol]]\nstart = \"0x1000\"\nsize = \"0x8\"\n\n[[symbol]]\nstart = \"0x1010\"\nsize = \"0x1\"\n\n[code]\n\"0x2000\" = \"go\"\n");
    }

    #[test]
    fn a_build_directory_is_read_by_image_name_with_types_optional() {
        let dir = std::env::temp_dir().join(format!("sgi-facts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("p.image.code.json"), map(&row("0x1000", "0x10", ""))).unwrap();
        let facts = load_built(&dir, "software/firmware/x/generated/p.image", &config("o32", false)).unwrap();
        assert_eq!((facts.routines[0].address, facts.types), (0x1000, None));
        std::fs::write(dir.join("p.image.types.h"), "typedef int t;").unwrap();
        assert_eq!(load_built(&dir, "p.image", &config("o32", false)).unwrap().types.as_deref(), Some("typedef int t;"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn map(rows: &str) -> String {
        format!(r#"{{"functions":[{rows}]}}"#)
    }

    fn row(address: &str, size: &str, extra: &str) -> String {
        format!(r#"{{"address":{{"address":"{address}","segment":"s"}},"size":"{size}"{extra}}}"#)
    }

    #[test]
    fn a_routine_in_a_linked_block_sits_where_it_runs() {
        let text = map(&row("0xbfc06fd0", "0x10", r#","link_address":"0xa0004000""#));
        assert_eq!(parse_code_map(&text).unwrap().routines[0].address, 0xa000_4000);
    }

    #[test]
    fn names_need_confidence_and_a_shared_one_takes_its_address() {
        let text = map(&[
            row("0x1000", "0x10", r#","name":"good","confidence":65"#),
            row("0x1010", "0x10", r#","name":"weak","confidence":64"#),
            row("0x1020", "0x10", r#","name":"twin","confidence":90"#),
            row("0x1030", "0x10", r#","name":"twin","confidence":90"#),
        ]
        .join(","));
        let routines = parse_code_map(&text).unwrap().routines;
        let names: Vec<_> = routines.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["good", "fn_1010", "twin_1020", "twin_1030"]);
    }

    #[test]
    fn shared_tails_are_not_routines() {
        let text = map(&[row("0x1000", "0x10", ""), row("0x1010", "0x10", r#","kind":"tail""#)].join(","));
        assert_eq!(parse_code_map(&text).unwrap().routines.len(), 1);
    }

    #[test]
    fn an_entry_at_another_routines_delay_slot_is_retained_separately() {
        let text = map(&[row("0x1000", "0x14", ""), row("0x1010", "0x4", ""), row("0x1014", "0x10", "")].join(","));
        let facts = parse_code_map(&text).unwrap();
        let addresses: Vec<u64> = facts.routines.iter().map(|r| r.address).collect();
        assert_eq!(addresses, [0x1000, 0x1014]);
        assert_eq!(facts.delay_entries[0].address, 0x1010);
    }

    #[test]
    fn overlapping_routines_are_refused() {
        let text = map(&[row("0x1000", "0x20", ""), row("0x1010", "0x10", "")].join(","));
        assert!(parse_code_map(&text).unwrap_err().to_string().contains("overlap"));
    }

    #[test]
    fn data_addresses_have_the_same_shape_as_routine_ones() {
        let text = r#"{"functions":[],"data":[{"address":{"address":"0x81049234","segment":"s"},"name":"str_81049234","size":"0x8","type":"char[8]"}]}"#;
        let data = parse_code_map(text).unwrap().data;
        assert_eq!((data[0].address.address.as_str(), data[0].ty.as_str()), ("0x81049234", "char[8]"));
    }

    #[test]
    fn a_64_bit_image_has_its_32_bit_segments_sign_extended() {
        let text = r#"{"functions":[{"address":{"address":"0xbfc003c0"},"size":"0x9fc00000"}],"segments":[{"load":"0xbfc00000","entry":null,"regions":[{"address":"0x7fffffff"}]}]}"#;
        let want = text.replace("\"0xbfc", "\"0xffffffffbfc");
        let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        let place = |image, text: &str| read(&placed(&image, text.to_owned()).unwrap());
        assert_eq!(place(config("n64", false), text), read(&want));
        assert_eq!(place(config("n64", false), &want), read(&want));
        assert_eq!(place(config("n64", true), text), read(&want.replace("ffffbfc", "ffff9fc")));
        assert_eq!(place(config("o32", false), text), read(text));
    }

    fn config(abi: &str, cached: bool) -> Image {
        toml::from_str(&format!("abi = \"{abi}\"\ncached = {cached}\nimage = \"p\"\ncode_map = \"p\"")).unwrap()
    }

    #[test]
    fn sorted_with_prototypes_and_wide_addresses() {
        let text = map(&[row("0xc00000001fc00100", "0x8", r#","prototype":"int f(int a)""#), row("0xc00000001fc00000", "0x8", "")].join(","));
        let routines = parse_code_map(&text).unwrap().routines;
        assert_eq!(routines[0].address, 0xc000_0000_1fc0_0000);
        assert_eq!(routines[1].prototype.as_deref(), Some("int f(int a)"));
    }
}
