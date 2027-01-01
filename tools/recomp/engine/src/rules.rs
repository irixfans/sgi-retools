//! The rules file of RULES.md, format 1.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Default)]
pub struct Rules {
    pub pointer_bits: u32,
    /// (first, last, mask)
    pub alias_masks: Vec<(u64, u64, u64)>,
    pub types: BTreeMap<String, String>,
    pub names: BTreeMap<u64, String>,
    /// Routine starts, for a constant that is a function pointer.
    pub code: BTreeMap<u64, String>,
    pub windows: Vec<Window>,
    pub data: Vec<Data>,
    /// Data a reference to which becomes a symbol: (start, size).
    pub symbols: Vec<(u64, u64)>,
    pub privileged: BTreeMap<String, String>,
    pub cp0: Cp0,
    pub access64: Option<Access64>,
    pub device_memory: Option<DeviceMemory>,
    /// Routine start to the access widths it has unaligned instruction pairs for.
    pub unaligned: BTreeMap<u64, Vec<u32>>,
    pub attributes: Vec<Attributes>,
    /// `[[struct]]` rules are read but not applied yet.
    pub structs: usize,
}

#[derive(Debug)]
pub struct Window {
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub widths: Vec<u32>,
    pub variable_shift: Option<u32>,
    pub registers: String,
    pub offsets: BTreeMap<u64, Register>,
}

#[derive(Debug)]
pub struct Register {
    pub name: String,
    /// (stride, count)
    pub array: Option<(u64, u64)>,
}

#[derive(Debug)]
pub struct Data {
    pub start: u64,
    pub end: u64,
    pub read: String,
}

/// The runtime's single-instruction 64-bit load and store, for a 32-bit image whose compiler splits them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access64 {
    pub read: String,
    pub write: String,
}

/// Structures a device reads, reached through `path::read8`..`write64` so the runtime can order their bytes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMemory {
    pub path: String,
    pub types: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct Cp0 {
    pub calls: BTreeMap<String, String>,
    pub registers: BTreeMap<String, i64>,
}

#[derive(Debug)]
pub struct Attributes {
    pub start: u64,
    pub end: u64,
    pub offset_from: u64,
    pub lines: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u32,
    #[serde(default)]
    include: Vec<String>,
    image: Option<Image>,
    #[serde(default)]
    types: BTreeMap<String, String>,
    #[serde(default)]
    names: BTreeMap<String, String>,
    #[serde(default)]
    window: Vec<FileWindow>,
    #[serde(default, rename = "struct")]
    structs: Vec<FileStruct>,
    #[serde(default)]
    data: Vec<FileData>,
    #[serde(default)]
    symbol: Vec<FileSymbol>,
    #[serde(default)]
    code: BTreeMap<String, String>,
    #[serde(default)]
    privileged: BTreeMap<String, String>,
    cp0: Option<FileCp0>,
    access64: Option<Access64>,
    device_memory: Option<DeviceMemory>,
    #[serde(default)]
    unaligned: BTreeMap<String, Vec<u32>>,
    #[serde(default)]
    attributes: Vec<FileAttributes>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSymbol {
    start: String,
    size: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    pointer_bits: u32,
    #[serde(default)]
    alias_masks: Vec<[String; 3]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileWindow {
    path: String,
    base: String,
    size: String,
    widths: Vec<u32>,
    variable_shift: Option<u32>,
    registers: String,
    #[serde(default)]
    offsets: BTreeMap<String, FileRegister>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FileRegister {
    Name(String),
    Array { name: String, stride: String, count: u64 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct FileStruct {
    #[serde(rename = "type")]
    ty: String,
    window: String,
    fields: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileData {
    start: String,
    end: String,
    read: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCp0 {
    read32: Option<String>,
    write32: Option<String>,
    read64: Option<String>,
    write64: Option<String>,
    #[serde(default)]
    registers: BTreeMap<String, i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAttributes {
    start: String,
    end: String,
    offset_from: String,
    lines: Vec<String>,
}

fn hex(text: &str) -> Result<u64> {
    let digits = text.strip_prefix("0x").with_context(|| format!("not a hex number: {text}"))?;
    u64::from_str_radix(digits, 16).with_context(|| format!("not a hex number: {text}"))
}

impl Rules {
    pub fn parse(text: &str) -> Result<Rules> {
        let mut rules = Rules { pointer_bits: 32, ..Rules::default() };
        rules.add(text, None)?;
        Ok(rules)
    }

    /// Adds another file's text on top; it cannot include.
    pub fn merge(&mut self, text: &str) -> Result<()> {
        self.add(text, None)
    }

    /// Later files win on the same key; included files are read first.
    pub fn load(paths: &[impl AsRef<Path>]) -> Result<Rules> {
        let mut rules = Rules { pointer_bits: 32, ..Rules::default() };
        for path in paths {
            rules.add_file(path.as_ref(), 0)?;
        }
        Ok(rules)
    }

    fn add_file(&mut self, path: &Path, depth: u32) -> Result<()> {
        if depth > 8 {
            bail!("{}: includes nest too deeply", path.display());
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        self.add(&text, Some((path, depth))).with_context(|| format!("{}", path.display()))
    }

    fn add(&mut self, text: &str, from: Option<(&Path, u32)>) -> Result<()> {
        let file: File = toml::from_str(text)?;
        if file.format != 1 {
            bail!("rules format {}, want 1", file.format);
        }
        match from {
            Some((path, depth)) => {
                for include in &file.include {
                    self.add_file(&path.parent().unwrap_or(Path::new(".")).join(include), depth + 1)?;
                }
            }
            None if !file.include.is_empty() => bail!("include needs a file to be relative to"),
            None => {}
        }
        if let Some(image) = file.image {
            self.pointer_bits = image.pointer_bits;
            self.alias_masks =
                image.alias_masks.iter().map(|[a, b, c]| Ok((hex(a)?, hex(b)?, hex(c)?))).collect::<Result<_>>()?;
        }
        self.types.extend(file.types);
        for (address, name) in file.names {
            self.names.insert(hex(&address)?, name);
        }
        for w in file.window {
            let mut offsets = BTreeMap::new();
            for (offset, register) in w.offsets {
                let register = match register {
                    FileRegister::Name(name) => Register { name, array: None },
                    FileRegister::Array { name, stride, count } => Register { name, array: Some((hex(&stride)?, count)) },
                };
                offsets.insert(hex(&offset)?, register);
            }
            let window = Window {
                base: hex(&w.base)?,
                size: hex(&w.size)?,
                path: w.path,
                widths: w.widths,
                variable_shift: w.variable_shift,
                registers: w.registers,
                offsets,
            };
            self.windows.retain(|old| old.path != window.path);
            self.windows.push(window);
        }
        for d in file.data {
            self.data.push(Data { start: hex(&d.start)?, end: hex(&d.end)?, read: d.read });
        }
        for (address, name) in file.code {
            self.code.insert(hex(&address)?, name);
        }
        for s in file.symbol {
            self.symbols.push((hex(&s.start)?, hex(&s.size)?));
        }
        self.privileged.extend(file.privileged);
        for (address, widths) in file.unaligned {
            self.unaligned.insert(hex(&address)?, widths);
        }
        self.access64 = file.access64.or_else(|| self.access64.take());
        self.device_memory = file.device_memory.or_else(|| self.device_memory.take());
        if let Some(cp0) = file.cp0 {
            for (key, call) in [("read32", cp0.read32), ("write32", cp0.write32), ("read64", cp0.read64), ("write64", cp0.write64)] {
                if let Some(call) = call {
                    self.cp0.calls.insert(key.into(), call);
                }
            }
            self.cp0.registers.extend(cp0.registers);
        }
        for a in file.attributes {
            self.attributes.push(Attributes { start: hex(&a.start)?, end: hex(&a.end)?, offset_from: hex(&a.offset_from)?, lines: a.lines });
        }
        self.structs += file.structs.len();
        Ok(())
    }

    /// The start of the datum `address` falls in, seen through any alias.
    pub fn symbol(&self, address: u64) -> Option<u64> {
        let at = self.physical(address);
        self.symbols.iter().find(|(start, size)| (self.physical(*start)..self.physical(*start) + size).contains(&at)).map(|s| s.0)
    }

    /// The address with its segment bits stripped, so aliases of one place compare equal.
    pub fn physical(&self, address: u64) -> u64 {
        self.alias_masks.iter().find(|(first, last, _)| (*first..=*last).contains(&address)).map_or(address, |m| address & m.2)
    }
}
