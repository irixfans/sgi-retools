//! Stage 4 input: one compilable C translation unit per routine, built from Ghidra's C and the export.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

const PRELUDE: &str = include_str!("ghidra.h");

#[derive(Debug, Deserialize, Clone)]
pub struct Global {
    pub name: String,
    pub address: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub size: u64,
}

/// The widest access the routine makes at an address.
#[derive(Debug, Deserialize, Clone)]
pub struct Access {
    pub address: String,
    pub size: u64,
    /// Ghidra's type of the value, when it is a pointer.
    #[serde(rename = "type")]
    pub ty: Option<String>,
}

/// The CP0 registers Ghidra reads and writes as plain variables.
const CP0: &[&str] = &[
    "Index", "Random", "EntryLo0", "EntryLo1", "Context", "PageMask", "Wired", "BadVAddr", "Count", "EntryHi",
    "Compare", "Status", "Cause", "EPC", "PRId", "Config", "LLAddr", "WatchLo", "WatchHi", "XContext", "ErrCtl",
    "CacheErr", "TagLo", "TagHi", "ErrorEPC",
];

/// Rewrites Ghidra's `name._offset_size_` as a cast, which is not C otherwise.
fn subfields(c: &str, volatile: &BTreeSet<&str>) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = String::with_capacity(c.len());
    let mut rest = c;
    while let Some(dot) = rest.find("._") {
        let (before, after) = rest.split_at(dot);
        let start = before.trim_end_matches(word).len();
        let name = &before[start..];
        let mut parts = after[2..].splitn(3, '_');
        let field = match (parts.next(), parts.next(), parts.next()) {
            (Some(offset), Some(size), Some(tail)) if !name.is_empty() => {
                offset.parse::<u64>().ok().zip(size.parse::<u32>().ok().filter(|n| *n != 3).and_then(|n| sized(n, false))).map(|(o, t)| (o, t, tail))
            }
            _ => None,
        };
        match field {
            Some((offset, ty, tail)) => {
                let q = if volatile.contains(name) { "volatile " } else { "" };
                out.push_str(&before[..start]);
                out.push_str(&format!("(*({q}{ty} *)((char *)&{name} + {offset}))"));
                rest = tail;
            }
            None => {
                out.push_str(before);
                out.push_str("._");
                rest = &after[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Pseudo-operations Ghidra prints for instructions with no C form, and how to declare them.
const PSEUDO_OPS: &[(&str, &str)] = &[
    ("setCopReg", "void setCopReg(int, int, unsigned long long, ...);"),
    ("getCopReg", "unsigned long long getCopReg(int, int, ...);"),
    ("halt_baddata", "void halt_baddata(void);"),
    ("SYNC", "void SYNC(int);"),
    ("cacheOp", "void cacheOp(int, ...);"),
    ("trap", "void trap(int);"),
    ("syscall", "void syscall(int);"),
    ("TLB_read_indexed_entry", "void TLB_read_indexed_entry(int, ...);"),
    ("TLB_write_indexed_entry", "void TLB_write_indexed_entry(int, ...);"),
    ("TLB_write_random_entry", "void TLB_write_random_entry(int, ...);"),
    ("TLB_probe_for_matching_entry", "void TLB_probe_for_matching_entry(int, ...);"),
];

/// Identifiers in C text, skipping comments and string and character literals.
pub fn identifiers(c: &str) -> BTreeSet<&str> {
    let b = c.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'*') => i = c[i + 2..].find("*/").map_or(b.len(), |n| i + n + 4),
            b'/' if b.get(i + 1) == Some(&b'/') => i = c[i..].find('\n').map_or(b.len(), |n| i + n),
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            ch if ch.is_ascii_alphanumeric() || ch == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if !ch.is_ascii_digit() {
                    out.insert(&c[start..i]);
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn sized(bytes: u32, signed: bool) -> Option<&'static str> {
    Some(match (bytes, signed) {
        (1, false) => "uchar",
        (1, true) => "signed char",
        (2, false) => "ushort",
        (2, true) => "short",
        (3 | 4, false) => "uint",
        (3 | 4, true) => "int",
        (5..=8, false) => "ulonglong",
        (5..=8, true) => "longlong",
        _ => return None,
    })
}

/// A `#define` for Ghidra's CONCATab, SUBab, ZEXTab and SEXTab, where a and b are byte counts.
fn helper(name: &str) -> Option<String> {
    let (op, digits) = name.split_at(name.find(|c: char| c.is_ascii_digit())?);
    let mut d = digits.chars().map(|c| c.to_digit(10));
    let (a, b) = (d.next()??, d.next()??);
    if d.next().is_some() {
        return None;
    }
    let mask = |bytes: u32| if bytes >= 8 { "0xffffffffffffffffULL".to_owned() } else { format!("{:#x}ULL", (1u64 << (8 * bytes)) - 1) };
    Some(match op {
        "CONCAT" => {
            let out = sized(a + b, false)?;
            format!("#define {name}(h, l) (({out})((((ulonglong)(h) & {}) << {}) | ((ulonglong)(l) & {})))", mask(a), 8 * b, mask(b))
        }
        "SUB" => format!("#define {name}(x, n) (({})(((ulonglong)(x) >> (8 * (n))) & {}))", sized(b, false)?, mask(b)),
        "ZEXT" => format!("#define {name}(x) (({})({})(x))", sized(b, false)?, sized(a, false)?),
        "SEXT" => format!("#define {name}(x) (({})({})(x))", sized(b, true)?, sized(a, true)?),
        _ => return None,
    })
}

/// Ghidra's display name of a data type as a C type.
fn c_type(ty: &str, size: u64) -> String {
    match ty {
        "string" | "TerminatedCString" => format!("char[{}]", size.max(1)),
        "pointer" | "addr" => "void *".into(),
        _ => ty.replace("pointer", "void *"),
    }
}

/// The address and signedness in a name Ghidra makes up, such as `_DAT_81000000` or `iRambf000040`.
fn made_up(name: &str) -> Option<(u64, bool)> {
    let (prefix, digits) = match name.strip_prefix('_') {
        Some(rest) => ("", rest.strip_prefix("DAT_").or_else(|| rest.strip_prefix("UNK_"))?),
        None => name.split_once("Ram")?,
    };
    if !prefix.chars().all(|c| c.is_ascii_lowercase()) || digits.len() < 8 {
        return None;
    }
    Some((u64::from_str_radix(digits, 16).ok()?, matches!(prefix, "i" | "l")))
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn is_volatile(address: u64, volatile: &[(u64, u64)]) -> bool {
    volatile.iter().any(|&(lo, hi)| lo <= address && address < hi)
}

/// What one unit may refer to.
pub struct Context<'a> {
    /// Every exported function's name and C signature.
    pub signatures: &'a BTreeMap<&'a str, &'a str>,
    pub volatile: &'a [(u64, u64)],
    /// The image's type header from chips.
    pub types: Option<&'a str>,
    pub pointer_bytes: u32,
}

/// The translation unit for the routine `name` whose Ghidra C is `c`.
pub fn build(ctx: &Context, name: &str, c: &str, globals: &[Global], accesses: &[Access]) -> String {
    let used = identifiers(c);
    let mut out = String::from(PRELUDE);
    if let Some(types) = ctx.types {
        out.push_str(types);
        out.push('\n');
        // Ghidra gives a struct without fields one byte and does pointer arithmetic on it.
        for line in types.lines() {
            if let Some(tag) = line.strip_prefix("struct ").and_then(|l| l.strip_suffix(';')).filter(|t| !t.contains(' ')) {
                out.push_str(&format!("struct {tag} {{ char _opaque; }};\n"));
            }
        }
    }
    for id in &used {
        if let Some(define) = helper(id) {
            out.push_str(&define);
            out.push('\n');
        }
    }
    for (op, declaration) in PSEUDO_OPS {
        if used.contains(op) && !ctx.signatures.contains_key(op) {
            out.push_str(declaration);
            out.push('\n');
        }
    }
    let suffix = if ctx.pointer_bytes == 8 { "UL" } else { "U" };
    let mut volatiles = BTreeSet::new();
    // A constant address, so the rewrite rules and the checker see every access.
    let mut define = |name: &str, ty: &str, address: u64| {
        let volatile = if is_volatile(address, ctx.volatile) { "volatile " } else { "" };
        if !volatile.is_empty() {
            volatiles.insert(name.to_owned());
        }
        out.push_str(&format!("#define {name} (*({volatile}__typeof__({ty}) *){address:#x}{suffix})\n"));
    };
    let mut declared = BTreeSet::new();
    for g in globals {
        if used.contains(g.name.as_str()) && !ctx.signatures.contains_key(g.name.as_str()) {
            define(&g.name, &c_type(&g.ty, g.size), hex(&g.address));
            declared.insert(g.name.as_str());
        }
    }
    for id in used.iter().filter(|id| !declared.contains(*id)) {
        let Some((address, signed)) = made_up(id) else { continue };
        let Some(access) = accesses.iter().find(|a| hex(&a.address) == address) else { continue };
        let size = access.size;
        let known = globals.iter().find(|g| hex(&g.address) == address && g.size == size && !g.ty.starts_with("undefined"));
        let pointer = access.ty.as_deref().map(|t| c_type(t, size));
        if let Some(ty) = pointer.or_else(|| known.map(|g| c_type(&g.ty, size))).or_else(|| sized(size as u32, signed).map(str::to_owned)) {
            define(id, &ty, address);
        }
    }
    for id in &used {
        if *id != name && let Some(signature) = ctx.signatures.get(id) {
            out.push_str(signature);
            out.push_str(";\n");
        }
    }
    for id in CP0.iter().filter(|id| used.contains(*id) && !declared.contains(*id) && !ctx.signatures.contains_key(*id)) {
        out.push_str(&format!("extern volatile unsigned long long {id};\n"));
    }
    out.push_str(&subfields(c, &volatiles.iter().map(String::as_str).collect()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(name: &str, address: &str, ty: &str, size: u64) -> Global {
        Global { name: name.into(), address: address.into(), ty: ty.into(), size }
    }

    #[test]
    fn identifiers_skip_comments_and_literals() {
        let ids = identifiers("/* FUN_1 */ f(\"FUN_2 \\\" x\", 'y', 0x10u, a_1); // FUN_3\n");
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["a_1", "f"]);
    }

    #[test]
    fn declares_what_the_routine_uses_and_nothing_else() {
        let signatures = BTreeMap::from([("me", "void me(void)"), ("other", "int other(int a)"), ("unused", "void unused(void)")]);
        let ctx = Context { signatures: &signatures, volatile: &[(0xa000_0000, 0xbfc0_0000)], types: None, pointer_bytes: 4 };
        let globals = [global("DAT_bf000000", "0xbf000000", "undefined4", 4), global("s_hi", "0x81000100", "string", 3)];
        let unit = build(&ctx, "me", "void me(void) { DAT_bf000000 = other(1); f(s_hi); x = CONCAT44(a, b); }", &globals, &[]);
        assert!(unit.contains("#define DAT_bf000000 (*(volatile __typeof__(undefined4) *)0xbf000000U)"));
        assert!(unit.contains("#define s_hi (*(__typeof__(char[3]) *)0x81000100U)"));
        assert!(unit.contains("int other(int a);"));
        assert!(unit.contains("#define CONCAT44(h, l)"));
        assert!(!unit.contains("unused"));
        assert!(!unit.contains("void me(void);"));
    }

    #[test]
    fn declares_names_made_from_addresses_at_the_accessed_width() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[(0xbf00_0000, 0xbfc0_0000)], types: None, pointer_bytes: 4 };
        let globals = [global("UNK_bf000038", "0xbf000038", "undefined8", 8), global("DAT_81000000", "0x81000000", "undefined", 1)];
        let access = |a: &str, size| Access { address: a.into(), size, ty: None };
        let accesses = [access("0xbf000038", 8), access("0x81000000", 4), access("0x81000010", 2)];
        let c = "void me(void) { uRambf000038 = _DAT_81000000 + iRam0000000081000010 + lRam81000020 + uRegister00000f0; }";
        let unit = build(&ctx, "me", c, &globals, &accesses);
        assert!(unit.contains("#define uRambf000038 (*(volatile __typeof__(ulonglong) *)0xbf000038U)"));
        assert!(unit.contains("#define _DAT_81000000 (*(__typeof__(uint) *)0x81000000U)"));
        assert!(unit.contains("#define iRam0000000081000010 (*(__typeof__(short) *)0x81000010U)"));
        // No width, no declaration: better a compile error than a guess.
        assert!(!unit.contains("#define lRam81000020") && !unit.contains("#define uRegister"));
    }

    #[test]
    fn opaque_structs_get_the_one_byte_body_ghidra_assumes() {
        let signatures = BTreeMap::new();
        let types = "struct _C;\ntypedef struct _C C;\nstruct D { int a; };\n";
        let ctx = Context { signatures: &signatures, volatile: &[], types: Some(types), pointer_bytes: 4 };
        let unit = build(&ctx, "me", "void me(void) {}", &[], &[]);
        assert!(unit.contains("struct _C { char _opaque; };"));
        assert!(!unit.contains("struct D { char _opaque; };"));
    }

    #[test]
    fn subfields_and_cp0_registers_become_c() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[(0xbf00_0000, 0xbfc0_0000)], types: None, pointer_bytes: 4 };
        let globals = [global("DAT_bf000000", "0xbf000000", "undefined8", 8)];
        let c = "void me(void) { DAT_bf000000._4_4_ = uStack_8._0_2_ + Status; x = uStack_8._1_3_; }";
        let unit = build(&ctx, "me", c, &globals, &[]);
        assert!(unit.contains("(*(volatile uint *)((char *)&DAT_bf000000 + 4)) = (*(ushort *)((char *)&uStack_8 + 0)) + Status;"));
        assert!(unit.contains("extern volatile unsigned long long Status;"));
        // Three bytes have no C type.
        assert!(unit.contains("x = uStack_8._1_3_;"));
    }

    #[test]
    fn a_global_that_holds_a_pointer_keeps_its_pointer_type() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let access = Access { address: "0x81000000".into(), size: 4, ty: Some("code *".into()) };
        let unit = build(&ctx, "me", "void me(void) { (*_DAT_81000000)(); }", &[], &[access]);
        assert!(unit.contains("#define _DAT_81000000 (*(__typeof__(code *) *)0x81000000U)"));
    }

    #[test]
    fn concat_masks_odd_widths() {
        assert!(helper("CONCAT31").unwrap().contains("& 0xffffffULL) << 8"));
        assert!(helper("SUB41").unwrap().starts_with("#define SUB41(x, n) ((uchar)"));
        assert_eq!(helper("CONCAT88"), None);
        assert_eq!(helper("DAT_81000000"), None);
    }
}
