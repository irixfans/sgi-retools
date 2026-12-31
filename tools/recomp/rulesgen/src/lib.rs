//! Writes a rules file (RULES.md) and its register constants from stage-1 facts and register descriptions.

mod formula;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use toml::{Table, Value};

/// What the project that consumes the rules decides: its own paths and placement attributes.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// The runtime crate, e.g. `recomp_rt`.
    pub runtime: String,
    /// The module the generated register constants and windows are built as.
    pub registers: String,
    /// `read` and `write` paths for a 64-bit access as one instruction; used on 32-bit images.
    #[serde(default)]
    pub access64: Option<Table>,
    pub device_memory: Option<Table>,
}

pub struct Inputs<'a> {
    pub abi: &'a str,
    pub platform: &'a str,
    /// chips `devices/address-map.toml`.
    pub address_map: &'a str,
    /// The `defs-flat/1` register description of every unit found.
    pub units: &'a [String],
    /// The image's `code.json`.
    pub code_map: &'a str,
    pub project: &'a Project,
}

pub struct Output {
    pub rules: String,
    pub registers: String,
    /// Regions and registers that no rule covers, and why.
    pub skipped: Vec<String>,
}

/// Names below this matcher confidence are not used, as in the decompile stage.
const MIN_CONFIDENCE: u32 = 65;

/// MIPS IV CP0 registers by the names Ghidra gives them.
const CP0: &[(&str, i64)] = &[
    ("Index", 0), ("Random", 1), ("EntryLo0", 2), ("EntryLo1", 3), ("Context", 4), ("PageMask", 5), ("Wired", 6), ("BadVAddr", 8),
    ("Count", 9), ("EntryHi", 10), ("Compare", 11), ("Status", 12), ("Cause", 13), ("EPC", 14), ("PRId", 15), ("Config", 16),
    ("LLAddr", 17), ("WatchLo", 18), ("WatchHi", 19), ("XContext", 20), ("ErrCtl", 26), ("CacheErr", 27), ("TagLo", 28),
    ("TagHi", 29), ("ErrorEPC", 30), ("HWREna", 7), ("cop0_reg21", 21), ("cop0_reg22", 22), ("Debug", 23), ("DEPC", 24),
    ("PerfCnt", 25), ("DESAVE", 31),
];

/// C and Ghidra integer types.
const TYPES: &[(&str, &str)] = &[
    ("undefined", "u8"), ("undefined1", "u8"), ("undefined2", "u16"), ("undefined4", "u32"), ("undefined8", "u64"),
    ("byte", "u8"), ("ushort", "u16"), ("uint", "u32"), ("ulong", "u32"), ("ulonglong", "u64"), ("longlong", "i64"), ("sbyte", "i8"),
];

/// Ghidra's pseudo-operations; `{0}` is a runtime-crate path prefix, filled in per project.
const PRIVILEGED: &[(&str, &str)] = &[
    ("cacheOp", "cache::<{0}>({a1} as usize)"), ("setCopReg", "mtc0::<{1}>({a2} as u32)"), ("SYNC", "sync()"),
    ("TLB_write_indexed_entry", "tlbwi()"), ("TLB_write_random_entry", "tlbwr()"), ("TLB_read_indexed_entry", "tlbr()"),
    ("TLB_probe_for_matching_entry", "tlbp()"), ("trap", "trap::<{0}>()"),
];

#[derive(Deserialize)]
struct Map {
    region: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    platform: String,
    name: String,
    base: u64,
    length: Option<u64>,
    unit: String,
    access_widths: Option<Vec<i64>>,
    base_formula: Option<String>,
    base_note: Option<String>,
    /// `base` as the map states it, before the formula places it.
    #[serde(skip)]
    offset: u64,
    /// Lowest shift of a run-time variable in the formula.
    #[serde(skip)]
    shift: Option<u32>,
}

#[derive(Deserialize)]
struct Unit {
    schema: String,
    rows: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    unit: String,
    kind: String,
    name: String,
    offset: Option<u64>,
    width: Option<i64>,
    count: Option<u64>,
    stride: Option<u64>,
    space: Option<String>,
}

#[derive(Deserialize)]
struct CodeMap {
    functions: Vec<Function>,
}

#[derive(Deserialize)]
struct Function {
    address: Address,
    name: Option<String>,
    confidence: Option<u32>,
}

#[derive(Deserialize)]
struct Address {
    address: String,
}

#[derive(Clone)]
struct Register {
    name: String,
    unit: String,
    array: Option<(u64, u64)>,
}

/// The registers of one unit that a window can name, in offset order.
#[derive(Default)]
struct Registers {
    offsets: BTreeMap<u64, Register>,
    widths: BTreeSet<i64>,
}

impl Registers {
    fn add(&mut self, unit: &str, offset: u64, name: String, array: Option<(u64, u64)>, skipped: &mut Vec<String>) {
        if let Some(taken) = self.offsets.get(&offset) {
            skipped.push(format!("{unit}: {name} shares offset {offset:#x} with {}", taken.name));
        } else if self.offsets.values().any(|r| r.name == name && r.unit == unit) {
            skipped.push(format!("{unit}: a second register named {name}"));
        } else {
            self.offsets.insert(offset, Register { name, unit: unit.to_string(), array });
        }
    }

    /// Units of one window may each have a register of a name; the unit then tells them apart.
    fn qualify(&mut self) {
        let mut uses: BTreeMap<String, usize> = BTreeMap::new();
        for r in self.offsets.values() {
            *uses.entry(r.name.clone()).or_default() += 1;
        }
        for r in self.offsets.values_mut().filter(|r| uses[&r.name] > 1) {
            r.name = format!("{}_{}", identifier(&r.unit), r.name);
        }
    }
}

fn identifier(name: &str) -> String {
    let id: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    if id.starts_with(|c: char| c.is_ascii_digit()) { format!("R_{id}") } else { id }
}

fn registers(units: &[String], regions: &[Region], skipped: &mut Vec<String>) -> Result<BTreeMap<String, Registers>> {
    let mut all: BTreeMap<String, Registers> = BTreeMap::new();
    for text in units {
        let unit: Unit = serde_json::from_str(text).context("register description")?;
        if unit.schema != "defs-flat/1" {
            bail!("register description schema {}, want defs-flat/1", unit.schema);
        }
        for row in unit.rows.into_iter().filter(|r| r.kind == "register") {
            let Some(offset) = row.offset else { continue };
            let space = row.space.clone().unwrap_or_else(|| row.unit.clone());
            // another unit's window only where the map puts this one inside it; else a sub-space that shares its name
            let key = if space == row.unit || inside(regions, &row.unit, &space) { space } else { format!("{}/{space}", row.unit) };
            let entry = all.entry(key).or_default();
            entry.widths.extend(row.width);
            let array = match (row.count, row.stride) {
                (Some(count), Some(stride)) if count > 1 => Some((stride, count)),
                _ => None,
            };
            entry.add(&row.unit, offset, identifier(&row.name), array, skipped);
        }
    }
    Ok(all)
}

/// A 64-bit window is where its formula puts it at node 0; prose rules are skipped.
fn place(regions: Vec<Region>, skipped: &mut Vec<String>) -> Result<Vec<Region>> {
    let mut placed = Vec::new();
    for mut region in regions {
        if let Some(note) = &region.base_note {
            skipped.push(format!("{}: {note}", region.name));
        } else if let Some(text) = &region.base_formula {
            let term = formula::eval(text, region.base).with_context(|| format!("{}: base_formula {text:?}", region.name))?;
            (region.offset, region.base, region.shift) = (region.base, term.value, term.shift);
            placed.push(region);
        } else {
            skipped.push(format!("{}: no base_formula", region.name));
        }
    }
    Ok(placed)
}

/// A row inside another unit's row that starts the window adds registers to it; their offsets already count from the window.
fn nest(mut regions: Vec<Region>, units: &mut BTreeMap<String, Registers>, skipped: &mut Vec<String>) -> Vec<Region> {
    let mut nested: BTreeMap<(String, String), Vec<std::ops::Range<u64>>> = BTreeMap::new();
    let hosts: Vec<Option<String>> = regions
        .iter()
        .map(|row| {
            let (length, end) = (row.length?, row.offset + row.length?);
            regions
                .iter()
                .filter(|h| h.offset == 0 && h.unit != row.unit && h.base_formula == row.base_formula)
                .filter(|h| h.length.is_some_and(|l| l > length && end <= l))
                .max_by_key(|h| h.length)
                .map(|h| h.unit.clone())
        })
        .collect();
    let mut hosts = hosts.into_iter();
    regions.retain(|row| {
        let Some(host) = hosts.next().flatten() else { return true };
        let rows = nested.entry((host.clone(), row.unit.clone())).or_default();
        rows.push(row.offset..row.offset + row.length.unwrap_or(0));
        units.entry(host).or_default().widths.extend(row.access_widths.iter().flatten());
        false
    });
    for ((host, unit), rows) in nested {
        let Some(registers) = units.get(&unit) else {
            skipped.push(format!("{unit}: no registers described inside {host}"));
            continue;
        };
        let (offsets, widths) = (registers.offsets.clone(), registers.widths.clone());
        let window = units.entry(host.clone()).or_default();
        window.widths.extend(widths);
        for (offset, Register { name, unit: owner, array }) in offsets {
            let last = offset + array.map_or(0, |(stride, count)| stride * (count - 1));
            if rows.iter().any(|r| r.contains(&offset) && r.contains(&last)) {
                window.add(&owner, offset, name, array, skipped);
            } else {
                skipped.push(format!("{unit}: {name} at {offset:#x} is outside its rows in {host}"));
            }
        }
    }
    units.retain(|_, r| !r.offsets.is_empty());
    regions
}

fn inside(regions: &[Region], unit: &str, host: &str) -> bool {
    let end = |r: &Region| r.base + r.length.unwrap_or(0);
    regions
        .iter()
        .filter(|r| r.unit == unit)
        .any(|r| regions.iter().any(|h| h.unit == host && h.base <= r.base && end(r) <= end(h)))
}

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn table<const N: usize>(pairs: [(&str, Value); N]) -> Table {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

pub fn generate(inputs: &Inputs) -> Result<Output> {
    let (bits, wide) = match inputs.abi {
        "o32" => (32, false),
        "n64" => (64, true),
        other => bail!("unknown ABI {other}"),
    };
    let Project { runtime, registers: module, .. } = inputs.project;
    let mut skipped = Vec::new();
    let map: Map = toml::from_str(inputs.address_map).context("address map")?;
    let mut regions: Vec<Region> = map.region.into_iter().filter(|r| r.platform == inputs.platform && r.unit != "none").collect();
    if wide {
        regions = place(regions, &mut skipped)?;
    }
    regions.sort_by_key(|r| r.base);
    let mut units = registers(inputs.units, &regions, &mut skipped)?;
    if wide {
        regions = nest(regions, &mut units, &mut skipped);
    }
    units.values_mut().for_each(Registers::qualify);
    let mut windows = Vec::new();
    let mut instances = Vec::new();
    for region in &regions {
        let Some(length) = region.length else {
            skipped.push(format!("{} at {:#x}: no extent", region.name, region.base));
            continue;
        };
        if let Some(registers) = units.get(&region.unit) {
            windows.push((region, length, registers));
        } else {
            skipped.push(format!("{}: no registers described for {}", region.name, region.unit));
        }
    }
    let mut window_rules = Vec::new();
    let mut used: BTreeMap<&str, &Registers> = BTreeMap::new();
    for (region, length, registers) in &windows {
        let unit = region.unit.as_str();
        used.insert(unit, registers);
        let twins: Vec<u64> = windows.iter().filter(|w| w.0.unit == region.unit).map(|w| w.0.base).collect();
        let mut ident = identifier(unit);
        if twins.len() > 1 {
            write!(ident, "_{}", twins.iter().position(|b| *b == region.base).unwrap_or(0))?;
        }
        // KSEG1, where an o32 PROM reaches its devices; a 64-bit formula already has its segment
        let base = if wide { region.base } else { 0xa000_0000 | region.base };
        let mut widths = registers.widths.clone();
        widths.extend(region.access_widths.iter().flatten());
        let offsets: Table = registers
            .offsets
            .iter()
            .filter(|(offset, _)| **offset < *length)
            .map(|(offset, Register { name, array, .. })| {
                let value = match array {
                    Some((stride, count)) => Value::Table(table([
                        ("name", text(name)),
                        ("stride", text(format!("{stride:#x}"))),
                        ("count", Value::Integer(*count as i64)),
                    ])),
                    None => text(name),
                };
                (format!("{offset:#x}"), value)
            })
            .collect();
        let mut rule = table([
            ("path", text(format!("{module}::{ident}"))),
            ("base", text(format!("{base:#x}"))),
            ("size", text(format!("{length:#x}"))),
            ("widths", Value::Array(widths.into_iter().map(Value::Integer).collect())),
            ("registers", text(format!("{module}::{unit}"))),
            ("offsets", Value::Table(offsets)),
        ]);
        if let Some(shift) = region.shift {
            rule.insert("variable_shift".into(), Value::Integer(shift.into()));
        }
        window_rules.push(Value::Table(rule));
        instances.push((ident, base, if region.shift.is_some() { "NodeWindow" } else { "Window" }));
    }

    let code: CodeMap = serde_json::from_str(inputs.code_map).context("code map")?;
    let mut uses: BTreeMap<&str, usize> = BTreeMap::new();
    code.functions.iter().filter_map(|f| f.name.as_deref()).for_each(|n| *uses.entry(n).or_default() += 1);
    let mut names = Table::new();
    for f in &code.functions {
        if let Some(name) = f.name.as_deref().filter(|n| f.confidence.unwrap_or(0) >= MIN_CONFIDENCE && uses[n] == 1) {
            let at = &f.address.address;
            match u32::from_str_radix(at.trim_start_matches("0x"), 16) {
                // a 64-bit CPU holds these sign-extended, and code may use either of KSEG0 and KSEG1
                Ok(low) if wide && low >> 30 == 2 => {
                    for view in [low, low ^ 0x2000_0000] {
                        names.insert(format!("{:#x}", view as i32 as i64), text(name));
                    }
                }
                _ => {
                    names.insert(at.clone(), text(name));
                }
            }
        }
    }
    let cp0_call = |call: &str| text(format!("{runtime}::{call}"));
    let cp0 = table([
        ("read32", cp0_call("mfc0::<{0}>()")),
        ("write32", cp0_call("mtc0::<{0}>({a1})")),
        ("read64", cp0_call("dmfc0::<{0}>()")),
        ("write64", cp0_call("dmtc0::<{0}>({a1})")),
        ("registers", Value::Table(CP0.iter().map(|(n, r)| (n.to_string(), Value::Integer(*r))).collect())),
    ]);
    let masks = [["0x80000000", "0x9fffffff", "0x1fffffff"], ["0xa0000000", "0xbfffffff", "0x1fffffff"]];
    let wide_masks = [["0xffffffff80000000", "0xffffffff9fffffff", "0x1fffffff"], ["0xffffffffa0000000", "0xffffffffbfffffff", "0x1fffffff"]];
    let masks = if wide { wide_masks } else { masks };
    let image = table([
        ("pointer_bits", Value::Integer(bits)),
        ("alias_masks", Value::Array(masks.iter().map(|m| Value::Array(m.iter().map(|s| text(*s)).collect())).collect())),
    ]);
    let mut rules = table([
        ("format", Value::Integer(1)),
        ("image", Value::Table(image)),
        ("types", Value::Table(TYPES.iter().map(|(c, r)| (c.to_string(), text(*r))).collect())),
        ("names", Value::Table(names)),
        ("window", Value::Array(window_rules)),
        ("privileged", Value::Table(PRIVILEGED.iter().map(|(n, call)| (n.to_string(), cp0_call(call))).collect())),
        ("cp0", Value::Table(cp0)),
    ]);
    if let Some(access) = &inputs.project.access64 {
        rules.insert("access64".into(), Value::Table(access.clone()));
    }
    if let Some(memory) = &inputs.project.device_memory {
        rules.insert("device_memory".into(), Value::Table(memory.clone()));
    }

    let mut out = String::from("// Generated by sgi-rulesgen; do not edit.\n#![allow(non_snake_case, dead_code)]\n\n");
    for (ident, base, kind) in &instances {
        writeln!(out, "pub const {ident}: {runtime}::{kind} = {runtime}::{kind}::new({base:#x});")?;
    }
    for (unit, registers) in used {
        writeln!(out, "\npub mod {unit} {{")?;
        for (offset, Register { name, array, .. }) in &registers.offsets {
            match array {
                Some((stride, _)) => writeln!(out, "    pub const fn {name}(i: u32) -> u32 {{\n        {}\n    }}", element(*offset, *stride))?,
                None => writeln!(out, "    pub const {name}: u32 = {offset:#x};")?,
            }
        }
        out.push_str("}\n");
    }
    Ok(Output { rules: toml::to_string(&rules)?, registers: out, skipped })
}

/// The offset of element `i`, without the no-op terms clippy rejects.
fn element(offset: u64, stride: u64) -> String {
    let scaled = match stride {
        1 => "i".to_string(),
        _ => format!("i * {stride:#x}"),
    };
    match offset {
        0 => scaled,
        _ => format!("{offset:#x} + {scaled}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = r#"
[[region]]
platform = "ip32"
name = "second port"
base = 0x1f398000
length = 0x8000
unit = "uart"
kind = "registers"

[[region]]
platform = "ip32"
name = "first port"
base = 0x1f390000
length = 0x8000
unit = "uart"
kind = "registers"

[[region]]
platform = "ip32"
name = "bridge"
base = 0x14000000
length = 0x1000
unit = "bridge-chip"
kind = "registers"
access_widths = [32, 64]

[[region]]
platform = "ip32"
name = "copier block"
base = 0x14000300
length = 0x100
unit = "copier"
kind = "registers"

[[region]]
platform = "ip32"
name = "no extent"
base = 0x1a001000
unit = "uart"
kind = "registers"

[[region]]
platform = "ip27"
name = "another machine"
base = 0x0
length = 0x10
unit = "uart"
kind = "registers"
"#;

    fn unit(name: &str, rows: &str) -> String {
        format!(r#"{{"schema":"defs-flat/1","rows":[{rows}]}}"#).replace("UNIT", name)
    }

    const CODE: &str = r#"{
"functions": [
  {"address":{"address":"0x81000000"},"size":"0x10","name":"start","confidence":70},
  {"address":{"address":"0x81000010"},"size":"0x10","name":"guess","confidence":50},
  {"address":{"address":"0x81000020"},"size":"0x10","name":"twin","confidence":70},
  {"address":{"address":"0x81000030"},"size":"0x10","name":"twin","confidence":70}
],
"data": [
  {"address":{"address":"0x81048010"},"size":"0x10","name":"b","type":"unsigned int[4]","writable":false},
  {"address":{"address":"0x81048000"},"size":"0x10","name":"a","type":"unsigned short[8]","writable":false},
  {"address":{"address":"0x81048100"},"size":"0x8","name":"s","type":"char[8]","writable":false},
  {"address":{"address":"0x81048200"},"size":"0x4","name":"counter","type":"unsigned int","writable":true},
  {"address":{"address":"0x81048300"},"size":"0x4","name":"unsure","type":"unsigned int"}
]}"#;

    fn run() -> Output {
        let units = [
            unit("uart", r#"{"unit":"UNIT","kind":"register","name":"data","offset":0,"width":8,"count":1,"stride":1,"space":null},
                {"unit":"UNIT","kind":"register","name":"alias","offset":0,"width":8,"count":1,"stride":1,"space":null},
                {"unit":"UNIT","kind":"register","name":"config","offset":4,"width":8,"count":1,"stride":1,"space":"pci"},
                {"unit":"UNIT","kind":"register","name":"status","offset":1,"width":8,"count":1,"stride":1,"space":"UNIT"},
                {"unit":"UNIT","kind":"field","name":"data.bit","hi":0,"lo":0}"#),
            unit("bridge-chip", r#"{"unit":"UNIT","kind":"register","name":"bank","offset":512,"width":64,"count":8,"stride":8,"space":null}"#),
            unit("copier", r#"{"unit":"UNIT","kind":"register","name":"go","offset":768,"width":64,"count":1,"stride":8,"space":"bridge-chip"}"#),
            unit("stranger", r#"{"unit":"UNIT","kind":"register","name":"intruder","offset":1024,"width":32,"count":1,"stride":4,"space":"bridge-chip"}"#),
        ];
        let project = Project { runtime: "rt".into(), registers: "regs".into(), access64: None, device_memory: None };
        generate(&Inputs { abi: "o32", platform: "ip32", address_map: MAP, units: &units, code_map: CODE, project: &project }).unwrap()
    }

    fn rules() -> toml::Table {
        run().rules.parse().unwrap()
    }

    #[test]
    fn one_window_per_region_with_an_extent_named_by_unit_and_base_order() {
        let r = rules();
        let windows = r["window"].as_array().unwrap();
        let got: Vec<(&str, &str)> = windows.iter().map(|w| (w["path"].as_str().unwrap(), w["base"].as_str().unwrap())).collect();
        assert_eq!(got, [("regs::BRIDGE_CHIP", "0xb4000000"), ("regs::UART_0", "0xbf390000"), ("regs::UART_1", "0xbf398000")]);
        assert_eq!(windows[0]["widths"].as_array().unwrap().iter().map(|w| w.as_integer().unwrap()).collect::<Vec<_>>(), [32, 64]);
        assert_eq!(windows[1]["registers"].as_str(), Some("regs::uart"));
        assert!(run().skipped.iter().any(|s| s.contains("no extent")), "{:?}", run().skipped);
    }

    #[test]
    fn offsets_come_from_register_rows_of_the_window_space() {
        let r = rules();
        let uart = r["window"][1]["offsets"].as_table().unwrap();
        // a space named after its unit is the unit's own window
        assert_eq!(uart.len(), 2);
        assert_eq!(uart["0x1"].as_str(), Some("STATUS"));
        assert_eq!(uart["0x0"].as_str(), Some("DATA"));
        let bank = r["window"][0]["offsets"]["0x200"].as_table().unwrap();
        assert_eq!((bank["name"].as_str(), bank["stride"].as_str(), bank["count"].as_integer()), (Some("BANK"), Some("0x8"), Some(8)));
        // a unit whose space is another unit's has its registers in that unit's window
        assert_eq!(r["window"][0]["offsets"]["0x300"].as_str(), Some("GO"));
        assert!(run().skipped.iter().any(|s| s.contains("ALIAS shares")));
    }

    #[test]
    fn a_space_named_like_another_unit_is_not_that_units_window() {
        let bank = rules()["window"][0]["offsets"].as_table().unwrap().clone();
        assert!(!bank.contains_key("0x400"), "{bank:?}");
    }

    #[test]
    fn the_register_module_defines_every_constant_and_window_once() {
        let m = run().registers;
        for line in ["pub const BRIDGE_CHIP: rt::Window = rt::Window::new(0xb4000000);", "pub const UART_1: rt::Window = rt::Window::new(0xbf398000);",
                     "pub mod uart {", "pub const DATA: u32 = 0x0;", "pub const fn BANK(i: u32) -> u32 {", "0x200 + i * 0x8"] {
            assert!(m.contains(line), "missing {line}\n{m}");
        }
        assert_eq!(m.matches("pub mod uart {").count(), 1);
    }

    #[test]
    fn names_are_the_confident_unique_ones_and_data_tables_get_no_read_rule() {
        let r = rules();
        let names = r["names"].as_table().unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names["0x81000000"].as_str(), Some("start"));
        // the image packer puts the tables in the CPU's byte order, so a read rule would reverse them again
        assert!(r.get("data").is_none());
    }

    #[test]
    fn element_offsets_have_no_identity_terms() {
        assert_eq!(element(0x8, 1), "0x8 + i");
        assert_eq!(element(0, 0x20), "i * 0x20");
        assert_eq!(element(0, 1), "i");
        assert_eq!(element(0x200, 8), "0x200 + i * 0x8");
    }

    #[test]
    fn privileged_calls_and_cp0_statics_go_to_the_runtime() {
        let r = rules();
        assert_eq!(r["image"]["pointer_bits"].as_integer(), Some(32));
        assert_eq!(r["privileged"]["cacheOp"].as_str(), Some("rt::cache::<{0}>({a1} as usize)"));
        assert_eq!(r["privileged"]["setCopReg"].as_str(), Some("rt::mtc0::<{1}>({a2} as u32)"));
        assert_eq!(r["privileged"]["trap"].as_str(), Some("rt::trap::<{0}>()"));
        assert_eq!(r["cp0"]["read32"].as_str(), Some("rt::mfc0::<{0}>()"));
        assert_eq!(r["cp0"]["registers"]["Status"].as_integer(), Some(12));
        assert_eq!(r["cp0"]["registers"]["PerfCnt"].as_integer(), Some(25));
    }

    const WIDE_MAP: &str = r#"
[[region]]
platform = "ip27"
name = "node alias"
base = 0x0
length = 0x800000
unit = "hub"
space = "node-local"
base_formula = "0x9200000000000000 | nasid << 32 | 0x1 << 24 | 0x800000 | base"

[[region]]
platform = "ip27"
name = "local alias"
base = 0x0
length = 0x800000
unit = "hub"
space = "node-local"
base_formula = "0x9200000000000000 | 0x1 << 24 | base"

[[region]]
platform = "ip27"
name = "probed widget"
base = 0x100
length = 0x100
unit = "uart"
space = "node-local"
base_formula = "0x92000000_00000000 + (nasid << 33 | widget << 24) | base"

[[region]]
platform = "ip27"
name = "prose"
base = 0x20000
length = 0x8
unit = "hub"
space = "node-local"
base_formula = "0x200000000 + base"
base_note = "the global window depends on a register"

[[region]]
platform = "ip27"
name = "no formula"
base = 0x30000
length = 0x8
unit = "hub"
space = "node-local"
"#;

    fn run_wide(map: &str) -> Result<Output> {
        let units = [
            unit("hub", r#"{"unit":"UNIT","kind":"register","name":"status","offset":8,"width":64,"count":1,"stride":8,"space":null}"#),
            unit("uart", r#"{"unit":"UNIT","kind":"register","name":"data","offset":0,"width":8,"count":1,"stride":1,"space":null}"#),
        ];
        let project = Project { runtime: "rt".into(), registers: "regs".into(), access64: None, device_memory: None };
        generate(&Inputs { abi: "n64", platform: "ip27", address_map: map, units: &units, code_map: CODE, project: &project })
    }

    #[test]
    fn a_64_bit_window_is_its_formula_at_node_0_and_says_where_the_variables_start() {
        let out = run_wide(WIDE_MAP).unwrap();
        let r: toml::Table = out.rules.parse().unwrap();
        assert_eq!(r["names"]["0xffffffff81000000"].as_str(), Some("start"));
        assert_eq!(r["names"]["0xffffffffa1000000"].as_str(), Some("start"));
        let got: Vec<(&str, &str, Option<i64>)> = r["window"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (w["path"].as_str().unwrap(), w["base"].as_str().unwrap(), w.get("variable_shift").and_then(Value::as_integer)))
            .collect();
        assert_eq!(got, [
            ("regs::UART", "0x9200000000000100", Some(24)),
            ("regs::HUB_0", "0x9200000001000000", None),
            ("regs::HUB_1", "0x9200000001800000", Some(32)),
        ]);
        for line in ["pub const HUB_0: rt::Window = rt::Window::new(0x9200000001000000);",
                     "pub const HUB_1: rt::NodeWindow = rt::NodeWindow::new(0x9200000001800000);"] {
            assert!(out.registers.contains(line), "missing {line}\n{}", out.registers);
        }
        for line in ["prose: the global window depends on a register", "no formula: no base_formula"] {
            assert!(out.skipped.iter().any(|s| s.contains(line)), "{:?}", out.skipped);
        }
    }

    #[test]
    fn a_formula_outside_the_grammar_is_an_error() {
        for bad in ["base - 1", "base * 2", "node << 32 | base", "base | ", "(base", "base base", "1 << 65", "1 << nasid", "0xffffffffffffffff + 1", "1.5"] {
            let map = WIDE_MAP.replace("0x9200000000000000 | 0x1 << 24 | base", bad);
            let error = run_wide(&map).err().unwrap_or_else(|| panic!("accepted {bad}"));
            assert!(format!("{error:#}").contains("local alias"), "{bad}: {error:#}");
        }
    }

    const NESTED_MAP: &str = r#"
[[region]]
platform = "ip27"
name = "whole window"
base = 0x0
length = 0x1000
unit = "hub"
space = "node-local"
base_formula = "0x9200000000000000 | base"

[[region]]
platform = "ip27"
name = "inner block"
base = 0x100
length = 0x100
unit = "extra"
space = "node-local"
base_formula = "0x9200000000000000 | base"
access_widths = [32]

[[region]]
platform = "ip27"
name = "array inside the inner block"
base = 0x180
length = 0x10
unit = "views"
space = "node-local"
base_formula = "0x9200000000000000 | base"
"#;

    #[test]
    fn a_row_inside_a_whole_window_row_names_its_registers_in_that_window() {
        let row = |name: &str, offset: u64, count: u64| format!(r#"{{"unit":"UNIT","kind":"register","name":"{name}","offset":{offset},"width":64,"count":{count},"stride":8,"space":null}}"#);
        let units = [
            unit("hub", &[row("status", 8, 1), row("first", 0x100, 1)].join(",")),
            // offsets count from the window, not from the nested row
            unit("extra", &[row("first_again", 0x100, 1), row("status", 0x108, 1), row("wid", 0x110, 1), row("stray", 0x200, 1), row("long", 0x1f8, 2)].join(",")),
            unit("views", &row("table", 0x180, 2)),
        ];
        let project = Project { runtime: "rt".into(), registers: "regs".into(), access64: None, device_memory: None };
        let out = generate(&Inputs { abi: "n64", platform: "ip27", address_map: NESTED_MAP, units: &units, code_map: CODE, project: &project }).unwrap();
        let r: toml::Table = out.rules.parse().unwrap();
        let windows = r["window"].as_array().unwrap();
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0]["registers"].as_str(), Some("regs::hub"));
        assert_eq!(windows[0]["widths"].as_array().unwrap().iter().map(|w| w.as_integer().unwrap()).collect::<Vec<_>>(), [32, 64]);
        let offsets = windows[0]["offsets"].as_table().unwrap();
        assert_eq!(offsets.keys().collect::<Vec<_>>(), ["0x100", "0x108", "0x110", "0x180", "0x8"]);
        // two units' registers of one name are both told apart by their unit
        assert_eq!((offsets["0x8"].as_str(), offsets["0x108"].as_str()), (Some("HUB_STATUS"), Some("EXTRA_STATUS")));
        assert_eq!(offsets["0x110"].as_str(), Some("WID"));
        assert_eq!(offsets["0x180"]["name"].as_str(), Some("TABLE"));
        assert!(out.registers.contains("pub const WID: u32 = 0x110;") && !out.registers.contains("pub mod extra"), "{}", out.registers);
        for line in ["extra: FIRST_AGAIN shares offset 0x100 with FIRST", "extra: STRAY at 0x200 is outside its rows in hub", "extra: LONG at 0x1f8 is outside its rows in hub"] {
            assert!(out.skipped.iter().any(|s| s == line), "{line}: {:?}", out.skipped);
        }
    }

    #[test]
    fn the_projects_device_memory_table_reaches_the_rules() {
        let project: Project = toml::from_str("runtime = \"rt\"\nregisters = \"regs\"\n[device_memory]\npath = \"rt::bus\"\ntypes = [\"ring\"]\n").unwrap();
        let out = generate(&Inputs { abi: "o32", platform: "ip32", address_map: MAP, units: &[], code_map: CODE, project: &project }).unwrap();
        let rules: Table = out.rules.parse().unwrap();
        assert_eq!(rules["device_memory"]["path"].as_str(), Some("rt::bus"));
    }
}
