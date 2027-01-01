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
    /// Ghidra read it as a signed integer, so it prints no cast where one is widened.
    #[serde(default)]
    pub signed: bool,
}

/// The CP0 registers Ghidra reads and writes as plain variables, with their numbers.
const CP0: &[(&str, u32)] = &[
    ("Index", 0), ("Random", 1), ("EntryLo0", 2), ("EntryLo1", 3), ("Context", 4), ("PageMask", 5), ("Wired", 6), ("HWREna", 7),
    ("BadVAddr", 8), ("Count", 9), ("EntryHi", 10), ("Compare", 11), ("Status", 12), ("Cause", 13), ("EPC", 14), ("PRId", 15),
    ("Config", 16), ("LLAddr", 17), ("WatchLo", 18), ("WatchHi", 19), ("XContext", 20), ("cop0_reg21", 21), ("cop0_reg22", 22),
    ("Debug", 23), ("DEPC", 24), ("PerfCnt", 25), ("ErrCtl", 26), ("CacheErr", 27), ("TagLo", 28), ("TagHi", 29), ("ErrorEPC", 30),
    ("DESAVE", 31),
];

/// Declares a register the routine only moves with `mfc0` and `mtc0` as a word, so it is not read as 64 bits.
pub fn word_registers(unit: &str, code: &[u32]) -> String {
    // mfc0 and mtc0 are COP0 moves 0 and 4, their doubleword forms 1 and 5
    let moved = |number: u32, wide: u32| code.iter().any(|w| w >> 26 == 0x10 && (w >> 21 & 0x1f) & !4 == wide && w >> 11 & 0x1f == number);
    CP0.iter().filter(|(name, n)| moved(*n, 0) && !moved(*n, 1) && !unit.contains(&format!("{name}._"))).fold(unit.to_owned(), |unit, (name, _)| {
        unit.replace(&format!("extern volatile unsigned long long {name};"), &format!("extern volatile unsigned int {name};"))
    })
}

/// Reads the `n` big-endian bytes at `offset` from `base`, for the sizes no C type has.
fn from_bytes(base: &str, offset: i64, n: i64) -> String {
    let bytes = (0..n).map(|i| format!("((unsigned long long)((unsigned char *){base})[{}] << {})", offset + i, 8 * (n - 1 - i)));
    format!("({})", bytes.collect::<Vec<_>>().join(" | "))
}

/// Rewrites Ghidra's `name._offset_size_` as a cast, which is not C otherwise.
fn subfields(c: &str, volatile: &BTreeSet<&str>) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = String::with_capacity(c.len());
    let mut rest = c;
    while let Some(dot) = rest.find("._") {
        let (before, after) = rest.split_at(dot);
        let mut start = before.len();
        while before[..start].ends_with(']') {
            start = opening(&before[..start]);
        }
        start = before[..start].trim_end_matches(word).len();
        let name = &before[start..];
        let mut parts = after[2..].splitn(3, '_');
        let (offset, size, tail) = (parts.next(), parts.next(), parts.next());
        // Three bytes have no C type, so they are moved one at a time.
        if let (Some(Ok(o)), Some("3"), Some(tail), false) = (offset.map(str::parse::<u64>), size, tail, name.is_empty()) {
            let at = format!("(char *)&{name} + {o}");
            out.push_str(&before[..start]);
            match tail.strip_prefix(" = ").and_then(|t| t.split_once(';')) {
                Some((value, after)) if before[..start].trim_end_matches(' ').ends_with(['\n', '{', ';']) || before[..start].trim().is_empty() => {
                    out.push_str(&format!("PUT3({at}, {value});"));
                    rest = after;
                }
                _ => {
                    out.push_str(&format!("GET3({at})"));
                    rest = tail;
                }
            }
            continue;
        }
        // nor do five to seven; a wider read at the same offset takes the wrong bytes
        if let (Some(Ok(o)), Some(Ok(n @ 5..=7)), Some(tail), false) = (offset.map(str::parse), size.map(str::parse), tail, name.is_empty()) {
            out.push_str(&before[..start]);
            out.push_str(&from_bytes(&format!("&{name}"), o, n));
            rest = tail;
            continue;
        }
        let field = match (offset, size, tail) {
            (Some(offset), Some(size), Some(tail)) if !name.is_empty() => {
                // Ghidra widens with a signed cast only a piece it takes to be signed
                let signed = ["(int)", "(long)", "(longlong)"].iter().any(|cast| before[..start].ends_with(cast));
                offset.parse::<u64>().ok().zip(size.parse::<u32>().ok().and_then(|n| sized(n, signed))).map(|(o, t)| (o, t, tail))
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

/// Volatile, as the engine leaves it alone and rustc would call memset for the second loop.
const STRNCPY: &str = "static void builtin_strncpy(volatile char *to, const char *from, unsigned int n) {
    unsigned int i;
    for (i = 0; i < n && from[i]; i++) to[i] = from[i];
    for (; i < n; i++) to[i] = 0;
}
";

/// The image's byte order is big-endian, as are the offsets Ghidra prints.
const THREE_BYTES: &str = "#define GET3(p) (((unsigned int)((unsigned char *)(p))[0] << 16) | ((unsigned int)((unsigned char *)(p))[1] << 8) | ((unsigned char *)(p))[2])
#define PUT3(p, v) do { unsigned int t = (v); unsigned char *b = (unsigned char *)(p); b[0] = t >> 16; b[1] = t >> 8; b[2] = t; } while (0)
";

const TWO_BYTES: &str = "#define GET2(p) ((unsigned short)((((unsigned char *)(p))[0] << 8) | ((unsigned char *)(p))[1]))\n";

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
    let plain = name.strip_prefix('_').unwrap_or(name);
    let address = plain.strip_prefix("DAT_").or_else(|| plain.strip_prefix("UNK_")).or_else(|| name.strip_prefix("_var_")).or_else(|| name.strip_prefix("ram0x"));
    let (prefix, digits) = match address {
        Some(digits) => ("", digits),
        None => name.split_once("Ram")?,
    };
    if !prefix.chars().all(|c| c.is_ascii_lowercase()) || digits.len() < 8 {
        return None;
    }
    // `_1` names the byte that far into a global Ghidra split
    let (digits, offset) = digits.split_once('_').map_or(Some((digits, 0)), |(d, n)| Some((d, n.parse::<u64>().ok()?)))?;
    Some((u64::from_str_radix(digits, 16).ok()? + offset, matches!(prefix, "i" | "l")))
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn is_volatile(address: u64, volatile: &[(u64, u64)]) -> bool {
    volatile.iter().any(|&(lo, hi)| lo <= address && address < hi)
}

/// Ghidra prints a struct by its tag or its typedef, so both must name a type. It takes one without fields for a
/// single byte, and casts, compares and indexes it as that. A field the body calls through is declared as code.
fn nameable_structs(types: &str, c: &str) -> String {
    let typedefs: Vec<(&str, &str)> = types
        .lines()
        .filter_map(|l| l.strip_prefix("typedef struct ")?.strip_suffix(';')?.split_once(' '))
        .filter(|(_, name)| !name.contains(['{', '*', ' ']))
        .collect();
    let bodies: BTreeSet<&str> = types.lines().filter_map(|l| l.strip_prefix("struct ")?.split_once('{')).map(|(tag, _)| tag.trim()).collect();
    let opaque: BTreeSet<&str> = types.lines().filter_map(|l| l.strip_prefix("struct ")?.strip_suffix(';')).collect();
    let mut out = String::new();
    for line in types.lines() {
        match typedefs.iter().find(|(tag, name)| *line == format!("typedef struct {tag} {name};")) {
            Some((tag, name)) if !bodies.contains(tag) => out.push_str(&format!("typedef unsigned char {name};\n")),
            _ => match line.strip_prefix("    void *").and_then(|l| l.strip_suffix(';')) {
                Some(field) if c.contains(&format!("->{field})(")) || c.contains(&format!(".{field})(")) => {
                    out.push_str(&format!("    code *{field};\n"))
                }
                _ => out.push_str(&format!("{line}\n")),
            },
        }
    }
    let named: BTreeSet<&str> = typedefs.iter().map(|(_, name)| *name).collect();
    for tag in bodies.iter().filter(|t| !named.contains(*t)) {
        out.push_str(&format!("typedef struct {tag} {tag};\n"));
    }
    for tag in opaque.iter().filter(|t| !bodies.contains(*t) && !named.contains(*t)) {
        out.push_str(&format!("typedef unsigned char {tag};\n"));
    }
    out
}

/// A typedef for Ghidra's types of 3, 5, 6 or 7 bytes, which C lacks.
fn odd_width(name: &str) -> Option<String> {
    let (base, size) = name.split_at(name.len().checked_sub(1)?);
    let ty = match (base, size) {
        ("undefined" | "uint", "3") => "unsigned int",
        ("int", "3") => "int",
        ("undefined" | "uint", "5" | "6" | "7") => "unsigned long long",
        ("int", "5" | "6" | "7") => "long long",
        _ => return None,
    };
    Some(format!("typedef {ty} {name};\n"))
}

/// A global's name as Ghidra's C prints it.
fn printed(name: &str) -> String {
    name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_")
}

/// Where the bracket that closes `text` opens.
fn opening(text: &str) -> usize {
    let mut depth = 0;
    for (at, ch) in text.char_indices().rev() {
        match ch {
            ']' => depth += 1,
            '[' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return at;
        }
    }
    0
}

/// Ghidra gives a value the type of an array as wide as it is, which C can neither assign nor cast to.
fn whole_arrays(c: &str) -> String {
    const ELEMENTS: [(&str, u64); 6] = [("char", 1), ("uchar", 1), ("short", 2), ("ushort", 2), ("int", 4), ("uint", 4)];
    let mut out = c.to_owned();
    for (width, ty) in [(2, "ushort"), (4, "uint"), (8, "ulonglong")] {
        for (element, size) in ELEMENTS.into_iter().filter(|(_, size)| *size < width) {
            let count = width / size;
            let value = format!("({element}  [{count}])");
            let stored = format!(" = {value}");
            out = out
                .split_inclusive('\n')
                .map(|line| match line.split_once(&stored) {
                    Some((to, rest)) if to.trim_start().chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                        let name = to.trim_start();
                        format!("{}*({ty} *){name}{stored}{rest}", &to[..to.len() - name.len()])
                    }
                    _ => line.to_owned(),
                })
                .collect();
            out = out.replace(&format!("({element} (*) [{count}])"), &format!("({ty} *)")).replace(&value, &format!("({ty})"));
        }
    }
    out
}

/// Ghidra copies a short character array, and compares one with a constant, as the word it holds.
fn array_words(c: &str, globals: &[Global]) -> String {
    let mut out = c.to_owned();
    for (size, ty) in [("2", "ushort"), ("4", "uint"), ("8", "ulonglong")] {
        let local = format!(" [{size}];");
        let mut names: Vec<String> =
            c.lines().filter_map(|l| l.trim().strip_prefix("char ")?.strip_suffix(&local)).map(str::to_owned).collect();
        names.extend(c.lines().filter_map(|line| {
            let name = line.trim().strip_prefix("char (*")?.strip_suffix(&local)?.strip_suffix(')')?;
            Some(format!("*{name}"))
        }));
        names.extend(globals.iter().filter(|g| g.ty == format!("char[{size}]")).map(|g| printed(&g.name)));
        for name in &names {
            for op in ["==", "!="] {
                out = out.replace(&format!("({name} {op} ({ty})"), &format!("(*({ty} *){name} {op} ({ty})"));
            }
            for from in &names {
                out = out.replace(&format!(" {name} = {from};\n"), &format!(" *({ty} *){name} = *({ty} *){from};\n"));
            }
        }
    }
    out
}

/// A call through a data pointer needs it to be a pointer to code. `data` are the names declared as one.
fn called_data(c: &str, data: &BTreeSet<&str>) -> String {
    let mut out = String::with_capacity(c.len());
    let mut copied = 0;
    for (start, _) in c.match_indices("(*") {
        let operand = start + 2;
        let part = &c[operand..];
        let end = part.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')).unwrap_or(part.len());
        let (name, tail) = part.split_at(end);
        let after = match tail.strip_prefix('[') {
            Some(index) => {
                let mut depth = 1;
                let close = index.find(|ch| {
                    depth += i32::from(ch == '[') - i32::from(ch == ']');
                    depth == 0
                });
                close.map_or("", |at| &index[at + 1..])
            }
            None => tail,
        };
        let called = after.strip_prefix(')').is_some_and(|rest| rest.trim_start().starts_with('('));
        if !called {
            continue;
        }
        let parameter = [",", ")"].iter().any(|next| c.contains(&format!("void *{name}{next}")));
        let declaration = if tail.starts_with('[') { format!("void **{name};") } else { format!("void *{name};") };
        if data.contains(name) || parameter || c.lines().any(|line| line.trim() == declaration) {
            out.push_str(&c[copied..operand]);
            out.push_str("(code *)");
            copied = operand;
        }
    }
    out.push_str(&c[copied..]);
    out
}

/// Ghidra types some byte pointers `code *` and steps through them, which only a byte pointer can do in Rust. What
/// it stores through one is a byte,
fn byte_pointers(c: &str) -> String {
    let c = &c.replace("(code)", "(undefined1)");
    // and a local it types `code` holds one
    let c = &c.split_inclusive('\n').map(|l| if l.starts_with("  code ") && !l.contains('*') { l.replacen("code", "undefined1", 1) } else { l.into() }).collect::<String>();
    let names: Vec<&str> = c.lines().filter_map(|l| l.strip_prefix("  code *")?.strip_suffix(';').filter(|n| !n.contains(['*', ' ']))).collect();
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let stepped = |name: &&str| {
        c.match_indices(name).any(|(at, _)| {
            let (before, after) = (&c[..at], &c[at + name.len()..]);
            let whole = !before.ends_with(word) && !after.starts_with(word);
            let after = after.trim_start_matches(' ');
            whole && (after.starts_with(['+', '-', '[']) || before.ends_with("+ "))
        })
    };
    if !names.iter().any(stepped) {
        return c.to_owned();
    }
    // a cast that is called keeps its type
    let mut out = c.replace("(code *)", "(undefined *)").replace("(*(undefined *)", "(*(code *)");
    for name in names {
        out = out.replace(&format!("  code *{name};\n"), &format!("  undefined *{name};\n"));
        out = out.replace(&format!("(*{name})("), &format!("(*(code *){name})("));
    }
    out
}

/// A stack local as Ghidra declares it: its type, name, whether it is an array, and its offset from the stack
/// pointer at entry, which its name ends in.
fn stack_local(line: &str) -> Option<(&str, &str, bool, i64)> {
    let decl = line.strip_prefix("  ")?.trim_end().strip_suffix(';').filter(|d| !d.contains(['=', '(']))?;
    let (decl, array) = match decl.strip_suffix(']') {
        Some(d) => (d.split_once('[')?.0.trim_end(), true),
        None => (decl, false),
    };
    let at = decl.rfind([' ', '*'])?;
    let (ty, name) = (decl[..=at].trim_end(), &decl[at + 1..]);
    let (kind, offset) = name.rsplit_once('_')?;
    let offset = i64::from_str_radix(offset, 16).ok()?;
    // n64 Ghidra calls some of them local_
    let offset = if kind.ends_with("Stack") || kind == "local" { -offset } else if kind.ends_with("StackX") { offset } else { return None };
    Some((ty, name, array, offset))
}

/// A discarded assignment to an unnamed Ghidra temporary still evaluates its value.
fn discard_unused_unique(c: &str) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let value = |line: &str| {
        let (name, value) = line.strip_suffix(';')?.split_once(" = ")?;
        let id = name.strip_prefix("unique0x")?;
        if id.is_empty() || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let once = c.match_indices(name).filter(|(at, _)| {
            !c[..*at].ends_with(word) && !c[*at + name.len()..].starts_with(word)
        }).nth(1).is_none();
        once.then(|| value.to_owned())
    };
    let mut out = String::with_capacity(c.len());
    for line in c.split_inclusive('\n') {
        let statement = line.trim_start();
        if let Some(value) = value(statement.trim_end()) {
            out.push_str(&line[..line.len() - statement.len()]);
            out.push_str(&format!("(void)({value});\n"));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Code that runs past one stack local into the next needs them where the original had them, so a routine with a
/// stack array, or with argument slots it may walk, gets one block laid out as Ghidra names it.
fn one_frame(c: &str) -> String {
    // the declarations are what comes before the first blank line
    let Some((declarations, statements)) = c.split_once("\n  \n") else { return c.to_owned() };
    // a variadic routine's argument slots stay as they are: the engine finds its va_list by them
    let variadic = declarations.contains("...)");
    let local = |line| stack_local(line).filter(|l| !(variadic && l.3 > 0));
    let locals: Vec<_> = declarations.lines().filter_map(local).collect();
    // `_name` is Ghidra's access over a local and the ones after it, as wide as the piece it moves
    let wide = |name: &str| {
        let rest = statements.split_once(&format!(" _{name} = "))?.1;
        let piece = rest.split_once(';')?.0;
        if piece.starts_with("CONCAT12(") || piece.starts_with("CONCAT21(") {
            return Some(3);
        }
        let bytes = piece.strip_suffix('_')?.rsplit_once('_')?.1.parse().ok()?;
        sized(bytes, false).map(|_| bytes)
    };
    if locals.len() < 2 || !locals.iter().any(|(_, name, array, offset)| *array || *offset > 0 || wide(name).is_some()) {
        return c.to_owned();
    }
    let low = locals.iter().map(|l| l.3).min().unwrap_or(0).min(0).div_euclid(8) * 8;
    let high = locals.iter().map(|l| l.3).max().unwrap_or(0).max(0) + 32;
    let mut out = String::new();
    let mut declared = false;
    let mut body = statements.to_owned();
    for line in declarations.split_inclusive('\n') {
        let Some((ty, name, array, offset)) = local(line) else {
            out.push_str(line);
            continue;
        };
        if !declared {
            out.push_str(&format!("  undefined8 stack_block [{}];\n", (high - low + 7) / 8));
            declared = true;
        }
        let at = format!("({ty} *)((char *)stack_block + {})", offset - low);
        // no C type is 5, 6 or 7 bytes wide, so such a local is put together from its bytes
        let odd = ty.strip_prefix("undefined").or_else(|| ty.strip_prefix("uint")).and_then(|n| n.parse::<i64>().ok()).filter(|n| (5..8).contains(n));
        let value = match odd {
            Some(n) if !array => from_bytes("stack_block", offset - low, n),
            _ if array => format!("({at})"),
            _ => format!("(*{at})"),
        };
        out.push_str(&format!("#define {name} {value}\n"));
        let bytes = wide(name);
        if bytes == Some(3) {
            // The wider name covers three bytes, so a word access would touch the next byte.
            let at = format!("(char *)stack_block + {}", offset - low);
            let assign = format!("_{name} = ");
            for (start, _) in body.clone().rmatch_indices(&assign) {
                let rhs = start + assign.len();
                if !body[..start].rsplit('\n').next().unwrap_or_default().trim().is_empty() {
                    continue;
                }
                if let Some((value, _)) = body[rhs..].split_once(';') {
                    body.replace_range(start..rhs + value.len(), &format!("PUT3({at}, {value})"));
                }
            }
            out.push_str(&format!("#define _{name} GET3({at})\n"));
        } else if let Some(ty) = bytes.and_then(|size| sized(size, false)) {
            out.push_str(&format!("#define _{name} (*({ty} *)((char *)stack_block + {}))\n", offset - low));
        }
    }
    // the last declaration lost its newline to the split
    let gap = if out.ends_with('\n') { "  \n" } else { "\n  \n" };
    out + gap + &body
}

/// An array `one_frame` moved into the shared block is a pointer there, so its name is already its address.
fn shared_arrays(body: String) -> String {
    let names: Vec<String> = body
        .lines()
        .filter_map(|l| l.strip_prefix("#define ")?.split_once(" (("))
        .filter(|(_, value)| value.contains("(char *)stack_block"))
        .map(|(name, _)| name.to_owned())
        .collect();
    names.iter().fold(body, |body, name| body.replace(&format!("(char *)&{name} + "), &format!("(char *){name} + ")))
}

/// Ghidra spells 0xff as -1 against a byte behind some typedefs of `unsigned char`, where C would never match it.
fn unsigned_bytes(c: &str) -> String {
    let declared = |line: &str| {
        let line = line.trim_start().strip_suffix(';')?;
        ["UCHAR *", "uchar *", "byte *"].iter().find_map(|t| line.strip_prefix(t)).map(str::to_owned)
    };
    let names: Vec<String> = c.lines().filter_map(declared).filter(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).collect();
    names.iter().fold(c.to_owned(), |c, name| {
        ["==", "!="].iter().fold(c, |c, op| c.replace(&format!("(*{name} {op} -1)"), &format!("(*{name} {op} 0xff)")))
    })
}

/// c2rust transmutes a function pointer cast straight to a narrower integer, which does not compile.
fn code_casts(c: &str) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let names: Vec<&str> = c.lines().filter_map(|l| l.trim().strip_prefix("code *")?.strip_suffix(';')).filter(|n| n.chars().all(word)).collect();
    names.iter().fold(c.to_owned(), |c, name| {
        ["char", "uchar", "byte", "short", "ushort", "int", "uint"].iter().fold(c, |c, ty| {
            let cast = format!("({ty}){name}");
            let mut parts = c.split(&cast);
            let mut out = parts.next().unwrap_or_default().to_owned();
            for part in parts {
                out.push_str(&if part.starts_with(word) { cast.clone() } else { format!("({ty})(long){name}") });
                out.push_str(part);
            }
            out
        })
    })
}

/// Ghidra means the signed minimum by `-0x80000000`, but C types that constant unsigned.
fn minimum_integers(c: &str) -> String {
    let minimums = [("-0x8000000000000000", "(-0x7fffffffffffffffLL - 1)"), ("-0x80000000", "(-0x7fffffff - 1)")];
    minimums.iter().fold(c.to_owned(), |c, (literal, signed)| {
        let mut parts = c.split(literal);
        let mut out = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let longer = part.starts_with(|c: char| c.is_ascii_alphanumeric());
            out.push_str(if longer { literal } else { signed });
            out.push_str(part);
        }
        out
    })
}

/// A PROM running in KSEG1 has KSEG0 addresses in its switch tables, and Ghidra labels the cases with the
/// addresses it decompiled. Fold the value read into the labels' view.
fn aliased_cases(c: &str) -> String {
    let kseg1 = |line: &str| {
        let label = line.trim().strip_prefix("case 0x").and_then(|l| l.strip_suffix(':'));
        label.and_then(|l| u64::from_str_radix(l, 16).ok()).map(|v| (0xa000_0000..0xc000_0000).contains(&(v & 0xffff_ffff)))
    };
    let lines: Vec<&str> = c.split_inclusive('\n').collect();
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        match line.trim_end().strip_suffix(") {").filter(|l| l.trim_start().starts_with("switch(")) {
            Some(head) if lines[i + 1..].iter().find_map(|l| kseg1(l.trim_end())) == Some(true) => {
                out.push_str(&format!("{head} | 0x20000000) {{\n"));
            }
            _ => out.push_str(line),
        }
    }
    out
}

/// Ghidra names a pointer after its string and prints characters like `<` as they are. It swaps the others one for
/// one, so the printed name has the length of the symbol's and ends in its address.
fn respell(c: &str, globals: &[Global]) -> String {
    let mut c = c.to_owned();
    for g in globals {
        if g.name.starts_with("switchdataD_") {
            let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
            let table = format!("::{}", g.name);
            let uses: Vec<usize> = c.match_indices(&table).map(|(at, _)| at).collect();
            for at in uses.into_iter().rev() {
                let start = c[..at].trim_end_matches(word).len();
                let switch = c[start..at].strip_prefix("switchD_");
                if switch.is_some_and(|address| !address.is_empty() && address.bytes().all(|b| b.is_ascii_hexdigit()))
                    && !c[at + table.len()..].starts_with(word)
                {
                    c.replace_range(start..at + 2, "");
                }
            }
        }
        let plain = printed(&g.name);
        let (Some(head), Some(tail)) = (g.name.split_inclusive('_').next(), g.name.rfind('_').map(|i| &g.name[i..])) else { continue };
        if plain == g.name {
            continue;
        }
        let ends: Vec<usize> = c.match_indices(tail).map(|(i, _)| i + tail.len()).collect();
        for end in ends.into_iter().rev() {
            let Some(start) = end.checked_sub(g.name.len()).filter(|&i| c.is_char_boundary(i)) else { continue };
            if c[start..end].starts_with(head) {
                c.replace_range(start..end, &plain);
            }
        }
    }
    c
}

/// Ghidra names only the low half of a 64-bit coprocessor register, and prints its other half as a register
/// of no name joined to it.
fn whole_registers(c: &str) -> String {
    const HEAD: &str = "CONCAT44(uRegister";
    let mut parts = c.split(HEAD);
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.split_once(',').and_then(|(_, rest)| rest.split_once(')')) {
            Some((register, rest)) => out.extend([register, rest]),
            None => out.extend([HEAD, part]),
        }
    }
    out
}

/// Ghidra writes one `tlbr` as the four registers it loads. Keep the instruction; the registers are read where used.
fn tlb_operations(c: &str) -> String {
    let mut out = String::with_capacity(c.len());
    for line in c.split_inclusive('\n') {
        let text = line.trim();
        if let Some(entry_hi) = text.strip_prefix("Index = TLB_probe_for_matching_entry(").and_then(|args| args.strip_suffix(");")) {
            let indent = &line[..line.len() - line.trim_start().len()];
            out.push_str(&format!("{indent}setCopReg(0,EntryHi,{entry_hi});\n{indent}TLB_probe_for_matching_entry(0);\n"));
            continue;
        }
        let read = ["entryHi", "entryLo0", "entryLo1", "entryPageMask"].iter().find_map(|register| {
            let (to, index) = text.split_once(&format!("TLB_read_indexed_{register}("))?;
            let target = to.trim_end().strip_suffix('=').map_or("", str::trim);
            let own = register.strip_prefix("entry").unwrap_or(register);
            let own = if own == "PageMask" { own.to_owned() } else { format!("Entry{own}") };
            (to.is_empty() || target == own).then(|| (*register, index.to_owned()))
        });
        match read {
            Some(("entryHi", index)) => {
                let indent = &line[..line.len() - line.trim_start().len()];
                out.push_str(&format!("{indent}TLB_read_indexed_entry({index}\n"));
            }
            Some(_) => {}
            None => out.push_str(line),
        }
    }
    out
}

/// Whether every use of `id` takes its address or a part at an offset, so no width is needed.
fn only_addressed(c: &str, id: &str) -> bool {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    c.match_indices(id)
        .filter(|(at, _)| !c[..*at].ends_with(word) && !c[at + id.len()..].starts_with(word))
        .all(|(at, _)| c[..at].ends_with('&') || c[at + id.len()..].starts_with("._"))
}

/// A constant that is a routine's address through the cached or uncached segment is a pointer to it, which a
/// relinked build has elsewhere. `routines` is keyed by the uncached address.
pub fn name_code_addresses(c: &str, routines: &BTreeMap<u32, &str>) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = String::new();
    let mut at = 0;
    while let Some(found) = c[at..].find("0x") {
        let start = at + found;
        let digits = c[start + 2..].find(|ch: char| !ch.is_ascii_hexdigit()).map_or(c.len(), |n| start + 2 + n);
        let end = c[digits..].find(|ch| !matches!(ch, 'U' | 'L')).map_or(c.len(), |n| digits + n);
        let negative = c[..start].ends_with('-');
        let value = u32::from_str_radix(&c[start + 2..digits], 16).ok().map(|v| if negative { v.wrapping_neg() } else { v });
        let line = &c[..start][c[..start].rfind('\n').map_or(0, |n| n + 1)..];
        let name = value
            .filter(|v| (0x8000_0000..0xc000_0000).contains(v) && !c[..start].ends_with(word) && !line.trim_start().starts_with("case "))
            .and_then(|v| routines.get(&(v | 0x2000_0000)));
        match name {
            Some(name) => {
                out.push_str(&c[at..start - usize::from(negative)]);
                out.push_str(&format!("(int){name}"));
            }
            None => out.push_str(&c[at..end]),
        }
        at = end;
    }
    out.push_str(&c[at..]);
    out
}

/// Where each string literal of C text is, quotes included.
fn string_literals(c: &str) -> Vec<std::ops::Range<usize>> {
    let b = c.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'*') => i = c[i + 2..].find("*/").map_or(b.len(), |n| i + n + 4),
            q @ (b'"' | b'\'') => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                if q == b'"' && i <= b.len() {
                    out.push(start..i);
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// The bytes a C string holds, without the NUL.
fn string_bytes(literal: &str) -> Option<Vec<u8>> {
    let mut rest = literal.strip_prefix('"')?.strip_suffix('"')?.as_bytes();
    let mut out = Vec::new();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let (&escape, after) = rest.split_first()?;
        rest = after;
        out.push(match escape {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'a' => 7,
            b'b' => 8,
            b'v' => 11,
            b'f' => 12,
            b'0' => 0,
            b'x' => {
                let digits = std::str::from_utf8(rest.get(..2)?).ok()?;
                rest = &rest[2..];
                u8::from_str_radix(digits, 16).ok()?
            }
            other => other,
        });
    }
    Some(out)
}

/// Ghidra prints a pointer to characters as the string there. A routine that steps through one, compares its
/// address or stores into it means the image's bytes, so it gets the address: the one in `addresses` that holds it.
pub fn image_strings(c: &str, addresses: &BTreeSet<u64>, holds: impl Fn(u64, &[u8]) -> bool, pointer_bytes: u32) -> String {
    const OPERATORS: [&str; 8] = ["==", "!=", "<=", ">=", "+", "-", "<", ">"];
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let stored = |name: &str| {
        c.lines().filter_map(|l| l.split_once(" = ")).map(|(to, _)| to.trim_start()).any(|to| {
            to.strip_prefix('*').is_some_and(|p| p == name || p.ends_with(&format!(" *){name}")) || p.contains(&format!(")({name} + "))) || to.strip_prefix(name).is_some_and(|i| i.starts_with('['))
        })
    };
    let literals = string_literals(c);
    let image = |r: &std::ops::Range<usize>| {
        let (before, after) = (c[..r.start].trim_end(), c[r.end..].trim_start());
        let assigned = before.strip_suffix(" =").map(|b| &b[b.trim_end_matches(word).len()..]);
        after.starts_with('[') || OPERATORS.iter().any(|op| before.ends_with(op) || after.starts_with(op)) || assigned.is_some_and(stored)
    };
    let wanted: BTreeSet<&str> = literals.iter().filter(|r| image(r)).map(|r| &c[(*r).clone()]).collect();
    let suffix = if pointer_bytes == 8 { "UL" } else { "U" };
    let mut out = c.to_owned();
    for range in literals.into_iter().rev().filter(|r| wanted.contains(&c[r.clone()])) {
        let Some(mut bytes) = string_bytes(&c[range.clone()]) else { continue };
        bytes.push(0);
        let mut at = addresses.iter().filter(|a| holds(**a, &bytes));
        if let (Some(address), None) = (at.next(), at.next()) {
            out.replace_range(range, &format!("((char *){address:#x}{suffix})"));
        }
    }
    out
}

/// Ghidra's `char` does not say which way a byte widens. A routine with no `lb` and no shift that extends a byte
/// never sign-extends one, so its `char` values are unsigned.
pub fn unsigned_chars(c: &str, code: &[u32]) -> String {
    // lb, or sra and dsra32 by 24
    let extends = |w: &u32| w >> 26 == 0x20 || (w >> 26 == 0 && matches!(w & 0x3f, 0x03 | 0x3f) && w >> 6 & 0x1f == 24);
    if code.iter().any(extends) {
        return c.to_owned();
    }
    let mut out = String::new();
    let mut rest = c;
    while let Some(at) = rest.find("char ") {
        let (before, after) = rest.split_at(at);
        let name = after[5..].find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').unwrap_or(after.len() - 5);
        // a declaration of a single value, not a pointer, array or part of another type's name
        let declares = matches!(before.chars().last(), None | Some(' ' | '(' | ',' | '\n'))
            && name > 0
            && matches!(after[5 + name..].chars().next(), Some(';' | ',' | ')'));
        let dereferences = before.ends_with("*(") && after[5..].starts_with("*)");
        out.push_str(before);
        out.push_str(if declares || dereferences { "byte " } else { "char " });
        rest = &after[5..];
    }
    out.push_str(rest);
    // Ghidra also casts a byte argument to char before widening it
    for wide in ["short", "ushort", "int", "uint", "long", "ulong"] {
        out = out.replace(&format!("({wide})(char)"), &format!("({wide})(byte)"));
    }
    out
}

/// Ghidra orders a `char` against a character as signed, `cVar < '\0'` for a sign test. The build makes plain
/// `char` unsigned, so those operands are cast.
pub fn signed_tests(c: &str) -> String {
    let mut operands = Vec::new();
    for (at, op) in [" < ", " <= "].iter().flat_map(|op| c.match_indices(op)) {
        let line = &c[c[..at].rfind('\n').map_or(0, |n| n + 1)..at];
        if line.replace("\\\"", "").matches('"').count() % 2 == 1 {
            continue;
        }
        let after = at + op.len();
        let range = if c[after..].starts_with('\'') {
            operand_before(c, at)
        } else if c[..at].ends_with('\'') {
            after..operand_end(c, after)
        } else {
            continue;
        };
        // an operand Ghidra declares as a byte is compared unsigned there too
        let name = c[range.clone()].trim_start_matches(['*', '(']).split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').next();
        let byte = name.filter(|n| !n.is_empty()).is_some_and(|n| {
            ["byte ", "byte *", "uchar ", "uchar *"].iter().any(|ty| c.contains(&format!(" {ty}{n};")))
        });
        if !byte {
            operands.push(range);
        }
    }
    operands.sort_by_key(|r| r.start);
    let mut out = c.to_owned();
    for range in operands.into_iter().rev() {
        let cast = format!("(signed char)({})", &c[range.clone()]);
        out.replace_range(range, &cast);
    }
    out
}

/// The operand that ends at `end`, back to whatever binds more loosely than a comparison.
fn operand_before(c: &str, end: usize) -> std::ops::Range<usize> {
    let bytes = c.as_bytes();
    let (mut start, mut depth) = (end, 0);
    while start > 0 {
        match bytes[start - 1] {
            b')' | b']' => depth += 1,
            b'(' | b'[' if depth > 0 => depth -= 1,
            b'(' | b'[' | b'=' | b',' | b';' | b'?' | b':' | b'{' | b'}' if depth == 0 => break,
            b'&' | b'|' if depth == 0 && start > 1 && bytes[start - 2] == bytes[start - 1] => break,
            _ => {}
        }
        start -= 1;
    }
    let trimmed = c[start..end].trim_start();
    let trimmed = trimmed.strip_prefix("return ").unwrap_or(trimmed);
    end - trimmed.len()..end
}

fn operand_end(c: &str, start: usize) -> usize {
    let bytes = c.as_bytes();
    let mut depth = 0;
    for (at, &b) in bytes.iter().enumerate().skip(start) {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' if depth > 0 => depth -= 1,
            b')' | b']' | b',' | b';' | b'?' | b':' if depth == 0 => return at,
            b' ' if depth == 0 && (bytes[at + 1..].starts_with(b"&&") || bytes[at + 1..].starts_with(b"||")) => return at,
            _ => {}
        }
    }
    bytes.len()
}

/// Ghidra writes a byte of all ones as `cVar != -1`, which holds only for a signed `char`, and c2rust's choice
/// is not the build's. Both sides are compared as bytes.
pub fn negative_chars(c: &str) -> String {
    let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for (at, op) in [" == -", " != -"].iter().flat_map(|op| c.match_indices(op)) {
        let range = operand_before(c, at);
        let operand = &c[range.clone()];
        let name = operand.trim_start_matches('*').split('[').next().unwrap_or_default();
        let declared = |ty: &str| c.contains(&format!(" {ty}{name};"));
        let element = operand.starts_with('*') || operand.ends_with(']');
        if operand.starts_with("*(char *)") || operand.starts_with("(char)") || declared(if element { "char *" } else { "char " }) {
            let number = at + op.len() - 1;
            edits.push((range, format!("(byte)({operand})")));
            edits.push((number..number, "(byte)".to_owned()));
        }
    }
    edits.sort_by_key(|e| e.0.start);
    let mut out = c.to_owned();
    for (range, text) in edits.into_iter().rev() {
        out.replace_range(range, &text);
    }
    out
}

/// The same for halfwords: a routine with no `lh` and no shift that extends one only casts to `short` before
/// widening because Ghidra takes a narrow argument to arrive sign-extended.
pub fn unsigned_halves(c: &str, code: &[u32]) -> String {
    // lh, or sra and dsra32 by 16
    let extends = |w: &u32| w >> 26 == 0x21 || (w >> 26 == 0 && matches!(w & 0x3f, 0x03 | 0x3f) && w >> 6 & 0x1f == 16);
    let mut out = c.to_owned();
    if !code.iter().any(extends) {
        for wide in ["int", "uint", "long", "ulong"] {
            out = out.replace(&format!("({wide})(short)"), &format!("({wide})(ushort)"));
        }
    }
    out
}

/// Ghidra joins two byte loads into a halfword, which need not be aligned. Where the routine loads the bytes at an
/// offset and no halfword there, they are read one at a time.
pub fn split_halfwords(c: &str, code: &[u32]) -> String {
    let loads = |ops: [u32; 2]| code.iter().filter(move |w| ops.contains(&(**w >> 26))).map(|w| (w >> 21 & 31, *w as i16)).collect::<BTreeSet<_>>();
    // lb and lbu, then lh and lhu
    let (bytes, halves) = (loads([0x20, 0x24]), loads([0x21, 0x25]));
    let split = |offset: i16| {
        !halves.iter().any(|h| h.1 == offset) && bytes.iter().any(|&(base, at)| at == offset && bytes.contains(&(base, at.wrapping_add(1))))
    };
    let mut out = c.to_owned();
    for (ty, cast) in [("ushort", "GET2("), ("undefined2", "GET2("), ("short", "(short)GET2(")] {
        let read = format!("*({ty} *)");
        for (at, _) in out.clone().rmatch_indices(&read) {
            let from = at + read.len();
            let end = if out[from..].starts_with('(') {
                arguments(&out, from).last().map_or(from, |a| a.end + 1)
            } else {
                from + out[from..].find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').unwrap_or(0)
            };
            let pointer = &out[from..end];
            let last = pointer.trim_end_matches(')').rsplit_once(" + ").map_or("0", |(_, n)| n);
            let offset = match last.strip_prefix("0x") {
                Some(digits) => i16::from_str_radix(digits, 16).ok(),
                None => last.parse().ok(),
            };
            let after = out[end..].trim_start();
            let stored = after.starts_with(['=', '[']) && !after.starts_with("==") || after.split_once("= ").is_some_and(|(op, _)| ["|", "&", "^", "+", "-"].contains(&op));
            if !pointer.is_empty() && !stored && offset.is_some_and(split) {
                out.replace_range(at..end, &format!("{cast}{pointer})"));
            }
        }
    }
    out
}

/// Ghidra leaves the `f` off a constant, which makes C compute in double. A routine without double arithmetic
/// has only single constants.
pub fn single_constants(c: &str, code: &[u32]) -> String {
    // any operation on doubles, or cvt.d
    if code.iter().any(|w| w >> 26 == 17 && (w >> 21 & 31 == 17 || w >> 21 & 31 >= 16 && w & 63 == 33)) {
        return c.to_owned();
    }
    let mut out = String::new();
    let mut quote = None;
    let mut rest = c;
    while let Some(ch) = rest.chars().next() {
        let mut end = ch.len_utf8();
        if ch == '\\' {
            end += rest[end..].chars().next().map_or(0, char::len_utf8);
        } else if quote.is_some() || matches!(ch, '"' | '\'') {
            quote = if quote.is_none() { Some(ch) } else { quote.filter(|q| *q != ch) };
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            // a number runs on through its point and the sign of its exponent, a name does not
            let number = ch.is_ascii_digit() && !rest.starts_with("0x");
            let inside = |(i, x): (usize, char)| {
                x.is_ascii_alphanumeric() || x == '_' || number && (x == '.' || matches!(x, '+' | '-') && rest[..i].ends_with('e'))
            };
            end = rest.char_indices().find(|&at| !inside(at)).map_or(rest.len(), |(i, _)| i);
            if number && rest[..end].contains(['.', 'e']) {
                out.push_str(&rest[..end]);
                out.push('f');
                rest = &rest[end..];
                continue;
            }
        }
        out.push_str(&rest[..end]);
        rest = &rest[end..];
    }
    out
}

/// Ghidra calls the 64 bits of two o32 stack parameters `_a4`, C has only the words `a4` and `a5`.
pub fn parameter_pairs(c: &str) -> String {
    let mut out = c.to_owned();
    let names = identifiers(c);
    for n in 4..16 {
        let (whole, high, low) = (format!("_a{n}"), format!("a{n}"), format!("a{}", n + 1));
        if ![&whole, &high, &low].iter().all(|name| names.contains(name.as_str())) {
            continue;
        }
        let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
        for (at, _) in out.clone().rmatch_indices(&whole) {
            let after = at + whole.len();
            if out[..at].ends_with(word) || out[after..].starts_with(word) {
                continue;
            }
            match (out[after..].starts_with(" = "), out[after..].find(';')) {
                (true, Some(end)) => {
                    out.insert_str(after + end + 1, &format!(" {high} = (uint)(pair >> 0x20); {low} = (uint)pair; }}"));
                    out.replace_range(at..after, "{ ulonglong pair");
                }
                _ => out.replace_range(at..after, &format!("CONCAT44({high},{low})")),
            }
        }
    }
    out
}

/// How many bytes of `name` the pieces taken of it reach, as in `name._3_1_`.
fn pieces_end(c: &str, name: &str) -> u64 {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let end = |(at, _): (usize, &str)| {
        let mut parts = c[at + name.len()..].strip_prefix("._")?.splitn(3, '_');
        let (offset, size) = (parts.next()?.parse::<u64>().ok()?, parts.next()?.parse::<u64>().ok()?);
        (!c[..at].ends_with(word)).then_some(offset + size)
    };
    c.match_indices(name).filter_map(end).max().unwrap_or(0)
}

/// Ghidra can size a symbol at one byte while a routine takes its fourth, and `(byte)x` elsewhere needs
/// the whole, so an untyped global is as wide as the pieces any routine takes of it.
pub fn widen(mut routines: Vec<(&str, &mut Vec<Global>)>) {
    let mut reach: BTreeMap<String, u64> = BTreeMap::new();
    for (c, globals) in &routines {
        for g in globals.iter().filter(|g| g.ty.starts_with("undefined")) {
            let end = reach.entry(g.address.clone()).or_default();
            *end = (*end).max(pieces_end(c, &printed(&g.name)));
        }
    }
    for (_, globals) in &mut routines {
        for g in globals.iter_mut().filter(|g| g.ty.starts_with("undefined")) {
            let end = reach.get(&g.address).copied().unwrap_or(0);
            if let Some(width @ 2..=8) = end.checked_next_power_of_two() && end > g.size {
                (g.ty, g.size) = (format!("undefined{width}"), width);
            }
        }
    }
}

/// The arguments of the call whose bracket opens at `open`.
fn arguments(c: &str, open: usize) -> Vec<std::ops::Range<usize>> {
    let (mut start, mut depth, mut quote, mut escaped, mut out) = (open + 1, 0, None, false, Vec::new());
    for (at, ch) in c[open + 1..].char_indices().map(|(at, ch)| (open + 1 + at, ch)) {
        match (quote, ch) {
            _ if escaped => escaped = false,
            (Some(_), '\\') => escaped = true,
            (Some(q), _) => quote = Some(q).filter(|q| *q != ch),
            (None, '"' | '\'') => quote = Some(ch),
            (None, '(') => depth += 1,
            (None, ')') if depth == 0 => {
                if !out.is_empty() || !c[start..at].trim().is_empty() {
                    out.push(start..at);
                }
                return out;
            }
            (None, ')') => depth -= 1,
            (None, ',') if depth == 0 => out.push(std::mem::replace(&mut start, at + 1)..at),
            _ => {}
        }
    }
    Vec::new()
}

/// An n64 register holds a 32-bit value sign-extended, whatever its type, and n64's convention sign-extends a
/// narrower argument, so Ghidra passes an `undefined4`, `undefined2` or byte bare where C would zero-extend it.
pub fn extended_arguments(c: &str) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    const SIGNED: [(&str, &str); 4] = [("undefined4", "(int)"), ("undefined2", "(short)"), ("undefined1", "(signed char)"), ("undefined", "(signed char)")];
    let declared = |ty: &str, name: &str| {
        !name.is_empty() && name.chars().all(word) && [";", ",", ")"].iter().any(|end| c.contains(&format!("{ty} {name}{end}")))
    };
    let untyped = |argument: &str| {
        SIGNED.iter().find_map(|&(ty, cast)| {
            let typed = match argument.strip_prefix(&format!("*({ty} *)")) {
                Some(rest) => rest.chars().all(word) || rest.starts_with('(') && arguments(rest, 0).last().is_some_and(|a| a.end + 1 == rest.len()),
                None => declared(ty, argument),
            };
            typed.then_some(cast)
        })
    };
    let called = |open: usize| {
        let name = &c[c[..open].trim_end_matches(word).len()..open];
        // a pointer is called through `(*`, which no cast starts with
        let pointer = || {
            let mut depth = 0;
            let opens = c[..open].rfind(|ch| {
                depth += i32::from(ch == ')') - i32::from(ch == '(');
                depth == 0
            });
            opens.is_some_and(|at| c[at..].starts_with("(*"))
        };
        if name.is_empty() { pointer() } else { !["if", "while", "for", "switch", "return"].contains(&name) }
    };
    let body = c.find('{').unwrap_or(c.len());
    let calls = c.match_indices('(').map(|(at, _)| at).filter(|&at| at > body && called(at));
    let mut starts: Vec<(usize, &str)> = calls
        .flat_map(|at| arguments(c, at))
        .filter_map(|a| Some((a.end - c[a.clone()].trim_start().len(), untyped(c[a].trim())?)))
        .collect();
    starts.sort_unstable();
    let mut out = c.to_owned();
    starts.into_iter().rev().for_each(|(at, cast)| out.insert_str(at, cast));
    out
}

/// A call resolved through a table passes what the table's other routines take. A routine that declares fewer
/// arguments ignores the rest, but C refuses the call unless it goes through a pointer.
fn surplus_arguments(c: &str, own: &str, signatures: &BTreeMap<&str, &str>) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = c.to_owned();
    for name in identifiers(c).into_iter().filter(|name| *name != own) {
        let Some(signature) = signatures.get(name).filter(|s| !s.contains("...") && !s.ends_with("()")) else { continue };
        let Some(open) = signature.find('(') else { continue };
        let declared = if signature.ends_with("(void)") { 0 } else { arguments(signature, open).len() };
        for (at, _) in out.clone().rmatch_indices(&format!("{name}(")) {
            if !out[..at].ends_with(word) && arguments(&out, at + name.len()).len() > declared {
                out.replace_range(at..at + name.len(), &format!("(*(code *){name})"));
            }
        }
    }
    out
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
    let mut c = array_words(&whole_arrays(&tlb_operations(&whole_registers(&respell(c, globals)))), globals);
    c = aliased_cases(&one_frame(&byte_pointers(&discard_unused_unique(&c))));
    let code_pointer = |g: &&Global| {
        let ty = c_type(&g.ty, g.size);
        ty.starts_with("undefined *") || ty.starts_with("void *")
    };
    let data: Vec<String> = globals.iter().filter(code_pointer).map(|g| printed(&g.name)).collect();
    let untyped = accesses.iter().filter(|a| a.ty.as_deref().is_some_and(|t| t.starts_with("undefined *"))).filter_map(|a| {
        let address = hex(&a.address);
        identifiers(&c).into_iter().find(|id| made_up(id).is_some_and(|(at, _)| at == address)).map(str::to_owned)
    });
    let data: Vec<String> = data.into_iter().chain(untyped).collect();
    let c = &surplus_arguments(&called_data(&c, &data.iter().map(String::as_str).collect()), name, ctx.signatures);
    let used = identifiers(c);
    let mut out = String::from(PRELUDE);
    if let Some(types) = ctx.types {
        out.push_str(&nameable_structs(types, c));
    }
    for id in &used {
        if let Some(define) = odd_width(id).filter(|_| !c.contains(&format!("{id} *"))) {
            out.push_str(&define);
        }
    }
    if used.contains("builtin_strncpy") {
        out.push_str(STRNCPY);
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
        let printed = printed(&g.name);
        if let Some(name) = used.get(printed.as_str()).filter(|n| !ctx.signatures.contains_key(*n)) {
            let address = hex(&g.address);
            let signed_word = ctx.pointer_bytes == 8
                && g.ty == "undefined4"
                && accesses.iter().any(|a| a.signed && a.size == 4 && hex(&a.address) == address);
            let ty = if signed_word { "int".to_owned() } else { c_type(&g.ty, g.size) };
            define(name, &ty, address);
            declared.insert(*name);
        }
    }
    for id in used.iter().filter(|id| !declared.contains(*id)) {
        // `_name` is an access wider than the symbol `name`
        let wider = || globals.iter().find(|g| id.strip_prefix('_') == Some(&printed(&g.name))).map(|g| (hex(&g.address), false));
        let Some((address, signed)) = made_up(id).or_else(wider) else { continue };
        let Some(access) = accesses.iter().find(|a| hex(&a.address) == address) else {
            if only_addressed(c, id) {
                define(id, "undefined", address);
            }
            continue;
        };
        let size = access.size;
        let known = globals.iter().find(|g| hex(&g.address) == address && g.size == size && !g.ty.starts_with("undefined"));
        let pointer = access.ty.as_deref().map(|t| c_type(t, size));
        if let Some(ty) = pointer.or_else(|| known.map(|g| c_type(&g.ty, size))).or_else(|| sized(size as u32, signed || access.signed).map(str::to_owned)) {
            define(id, &ty, address);
        }
    }
    for id in &used {
        if *id != name && let Some(signature) = ctx.signatures.get(id) {
            out.push_str(signature);
            out.push_str(";\n");
        }
    }
    for id in CP0.iter().map(|(name, _)| name).filter(|id| used.contains(*id) && !declared.contains(*id) && !ctx.signatures.contains_key(*id)) {
        out.push_str(&format!("extern volatile unsigned long long {id};\n"));
    }
    let body = shared_arrays(subfields(&code_casts(&minimum_integers(&unsigned_bytes(c))), &volatiles.iter().map(String::as_str).collect()));
    if body.contains("GET3((") || body.contains("PUT3((") {
        out.push_str(THREE_BYTES);
    }
    if body.contains("GET2(") {
        out.push_str(TWO_BYTES);
    }
    out.push_str(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(name: &str, address: &str, ty: &str, size: u64) -> Global {
        Global { name: name.into(), address: address.into(), ty: ty.into(), size }
    }

    #[test]
    fn a_char_equal_to_a_negative_number_is_equal_to_its_byte() {
        let c = "  char cVar1;\n  char *pcVar2;\n  int iVar3;\n  while (cVar1 != -1 && *pcVar2 == -2 && pcVar2[1] != -0x10 && *(char *)(iVar3 + 2) == -1 && iVar3 != -1) {";
        let want = "  char cVar1;\n  char *pcVar2;\n  int iVar3;\n  while ((byte)(cVar1) != (byte)-1 && (byte)(*pcVar2) == (byte)-2 && (byte)(pcVar2[1]) != (byte)-0x10 && (byte)(*(char *)(iVar3 + 2)) == (byte)-1 && iVar3 != -1) {";
        assert_eq!(negative_chars(c), want);
    }

    #[test]
    fn an_ordered_comparison_with_a_character_is_of_a_signed_one() {
        for (c, want) in [
            ("if (cStack_1 < '\\0') {", "if ((signed char)(cStack_1) < '\\0') {"),
            ("if (*(char *)(iVar1 + 2) < '\\0') {", "if ((signed char)(*(char *)(iVar1 + 2)) < '\\0') {"),
            ("if (((cVar1 < '\\x01') || ('?' < pcVar2[1]))) {", "if ((((signed char)(cVar1) < '\\x01') || ('?' < (signed char)(pcVar2[1])))) {"),
            ("bVar1 = (char)uVar2 <= '\\0';", "bVar1 = (signed char)((char)uVar2) <= '\\0';"),
            ("return x < '\\0';", "return (signed char)(x) < '\\0';"),
            ("if (c == 'a') { printf(\"%d < 'b'\", c << '\\x01'); }", "if (c == 'a') { printf(\"%d < 'b'\", c << '\\x01'); }"),
        ] {
            assert_eq!(signed_tests(c), want);
        }
        let byte = "  byte *pbVar1;\n  if (*pbVar1 < 'a') {";
        assert_eq!(signed_tests(byte), byte);
    }

    #[test]
    fn a_string_the_routine_indexes_or_stores_into_is_the_images() {
        let image = |at: u64, bytes: &[u8]| matches!((at, bytes), (0x10, b"phy\n\x01\0") | (0x20, b"0123\0") | (0x30, b"kept\0") | (0x40 | 0x50, b"\0"));
        let addresses = BTreeSet::from([0x10, 0x20, 0x30, 0x40, 0x50]);
        let strings = |c: &str| image_strings(c, &addresses, image, 4);
        let c = "  p = \"phy\\n\\x01\";\n  sprintf(\"phy\\n\\x01\",\"kept\");\n  q = \"kept\";\n  p[8] = \"0123\"[i];\n";
        let want = "  p = ((char *)0x10U);\n  sprintf(((char *)0x10U),\"kept\");\n  q = \"kept\";\n  p[8] = ((char *)0x20U)[i];\n";
        assert_eq!(strings(c), want);
        assert_eq!(strings("*(char *)(p + 1) = 0;\n  p = \"0123\";\n"), "*(char *)(p + 1) = 0;\n  p = ((char *)0x20U);\n");
        assert_eq!(strings("*(uint *)p = 0;\n  p = \"0123\";\n"), "*(uint *)p = 0;\n  p = ((char *)0x20U);\n");
        assert_eq!(strings("while (p < \"0123\" && c == '\"') {"), "while (p < ((char *)0x20U) && c == '\"') {");
        // two places hold an empty string, so it cannot be told which is meant
        assert_eq!(strings("x = \"\"[i];"), "x = \"\"[i];");
    }

    #[test]
    fn a_halfword_the_routine_loads_as_two_bytes_is_read_as_them() {
        // lbu t0,12(v0); lbu t9,13(v0); lhu t1,2(s0); lbu t2,2(a0); lbu t3,3(a0)
        let code = [0x9048_000c, 0x9059_000d, 0x9609_0002, 0x908a_0002, 0x908b_0003];
        let c = "  x = (uint)*(ushort *)(p + 0xc) + (int)*(short *)((int)p + 0xc) + *(ushort *)(p + 2);\n  *(ushort *)(p + 0xc) = 1;\n  *(ushort *)(p + 0xc) |= 1;\n";
        let want = "  x = (uint)GET2((p + 0xc)) + (int)(short)GET2(((int)p + 0xc)) + *(ushort *)(p + 2);\n  *(ushort *)(p + 0xc) = 1;\n  *(ushort *)(p + 0xc) |= 1;\n";
        assert_eq!(split_halfwords(c, &code), want);
        assert_eq!(split_halfwords("x = *(ushort *)p;", &[0x9048_0000, 0x9059_0001]), "x = GET2(p);");
        // a halfword is loaded there too
        assert_eq!(split_halfwords("x = *(ushort *)p;", &[0x9048_0000, 0x9059_0001, 0x9609_0000]), "x = *(ushort *)p;");
    }

    #[test]
    fn an_untyped_word_fills_an_n64_argument_register_with_its_sign() {
        let c = "void f(undefined4 a0)\n{\n  undefined4 uVar1;\n  g(*(undefined4 *)((long)p + 0x38),\"(,\",uVar1,a0);\n  (**(code **)(p + 4))(1, *(undefined4 *)p);\n  x = (ulong)(uVar1) + h(*(undefined4 *)(p + 4) >> 1) + (int)(*q)(uVar1);\n  if (uVar1) {\n  }\n}\n";
        let want = "void f(undefined4 a0)\n{\n  undefined4 uVar1;\n  g((int)*(undefined4 *)((long)p + 0x38),\"(,\",(int)uVar1,(int)a0);\n  (**(code **)(p + 4))(1, (int)*(undefined4 *)p);\n  x = (ulong)(uVar1) + h(*(undefined4 *)(p + 4) >> 1) + (int)(*q)((int)uVar1);\n  if (uVar1) {\n  }\n}\n";
        assert_eq!(extended_arguments(c), want);
    }

    #[test]
    fn an_untyped_half_or_byte_fills_an_n64_argument_register_with_its_sign() {
        // lh a2,32(s0) before sprintf: Ghidra drops the extension the n64 convention implies
        let c = "void f(void)\n{\n  undefined2 uVar1;\n  undefined bVar2;\n  sprintf(s,\"%d %d %d\",*(undefined2 *)(p + 0x20),uVar1,*(undefined1 *)p,bVar2);\n}\n";
        let want = "void f(void)\n{\n  undefined2 uVar1;\n  undefined bVar2;\n  sprintf(s,\"%d %d %d\",(short)*(undefined2 *)(p + 0x20),(short)uVar1,(signed char)*(undefined1 *)p,(signed char)bVar2);\n}\n";
        assert_eq!(extended_arguments(c), want);
    }

    #[test]
    fn identifiers_skip_comments_and_literals() {
        let ids = identifiers("/* FUN_1 */ f(\"FUN_2 \\\" x\", 'y', 0x10u, a_1); // FUN_3\n");
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["a_1", "f"]);
    }

    #[test]
    fn a_code_pointer_that_is_stepped_through_is_a_byte_pointer() {
        let c = "void f(void)\n\n{\n  code *p;\n  code *q;\n  \n  p = (code *)0x10;\n  q = p + 4;\n  (*(code *)p)();\n  (*q)(**(code **)p);\n}\n";
        let want = "void f(void)\n\n{\n  undefined *p;\n  undefined *q;\n  \n  p = (undefined *)0x10;\n  q = p + 4;\n  (*(code *)p)();\n  (*(code *)q)(**(code **)p);\n}\n";
        assert_eq!(byte_pointers(c), want);
        // one that is only called keeps its type
        let c = "void f(void)\n\n{\n  code *p;\n  int i;\n  \n  p = (code *)0x10;\n  i = i + 1;\n  (*p)(i);\n}\n";
        assert_eq!(byte_pointers(c), c);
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
        let access = |a: &str, size| Access { address: a.into(), size, ty: None, signed: false };
        let accesses = [access("0xbf000038", 8), access("0x81000000", 4), access("0x81000010", 2)];
        let c = "void me(void) { uRambf000038 = _DAT_81000000 + iRam0000000081000010 + lRam81000020 + uRegister00000f0; }";
        let unit = build(&ctx, "me", c, &globals, &accesses);
        assert!(unit.contains("#define uRambf000038 (*(volatile __typeof__(ulonglong) *)0xbf000038U)"));
        assert!(unit.contains("#define _DAT_81000000 (*(__typeof__(uint) *)0x81000000U)"));
        assert!(unit.contains("#define iRam0000000081000010 (*(__typeof__(short) *)0x81000010U)"));
        // A name that says nothing of sign takes the one Ghidra read it with.
        let accesses = [Access { signed: true, ..access("0x81000004", 4) }];
        let unit = build(&ctx, "me", "void me(void) { x = (long)_DAT_81000004; }", &[], &accesses);
        assert!(unit.contains("#define _DAT_81000004 (*(__typeof__(int) *)0x81000004U)"));
        // Taking an address needs no width.
        let unit = build(&ctx, "me", "void me(void) { x = DAT_b4000000._4_4_; }", &[], &[]);
        assert!(unit.contains("#define DAT_b4000000 (*(__typeof__(undefined) *)0xb4000000U)"));
        // What Ghidra prints for an address without a symbol beside a wider global.
        let unit = build(&ctx, "me", "void me(void) { x = ram0x81000008; }", &[], &[access("0x81000008", 8)]);
        assert!(unit.contains("#define ram0x81000008 (*(__typeof__(ulonglong) *)0x81000008U)"));
        // No width, no declaration: better a compile error than a guess.
        assert!(!unit.contains("#define lRam81000020") && !unit.contains("#define uRegister"));
    }

    #[test]
    fn an_expanded_placeholder_uses_the_access_width() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[(0x9000_0000_0010_0000, 0x9000_0000_0020_0000)], types: None, pointer_bytes: 8 };
        let globals = [global("var_9000000000100020", "0x9000000000100020", "undefined", 1)];
        let accesses = [Access { address: "0x9000000000100020".into(), size: 8, ty: None, signed: true }];
        let unit = build(&ctx, "me", "long me(void) { return _var_9000000000100020; }", &globals, &accesses);
        assert!(unit.contains("#define _var_9000000000100020 (*(volatile __typeof__(longlong) *)0x9000000000100020UL)"));
        assert!(made_up("var_9000000000100020").is_none());
    }

    #[test]
    fn a_signed_word_access_widens_an_untyped_global_with_its_sign() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let globals = [
            global("DAT_9000000000100020", "0x9000000000100020", "undefined4", 4),
            global("typed_word", "0x9000000000100024", "uint", 4),
        ];
        let access = |address: &str| Access { address: address.into(), size: 4, ty: None, signed: true };
        let accesses = [access("0x9000000000100020"), access("0x9000000000100024")];
        let c = "long me(void) { return (long)DAT_9000000000100020 + (long)typed_word; }";
        let unit = build(&ctx, "me", c, &globals, &accesses);
        assert!(unit.contains("#define DAT_9000000000100020 (*(__typeof__(int) *)0x9000000000100020UL)"));
        assert!(unit.contains("#define typed_word (*(__typeof__(uint) *)0x9000000000100024UL)"));
    }

    #[test]
    fn a_struct_without_fields_becomes_the_byte_ghidra_takes_it_for() {
        let signatures = BTreeMap::new();
        let types = "struct _C;\ntypedef struct _C C;\ntypedef struct D D;\nstruct D { int a; };\n";
        let ctx = Context { signatures: &signatures, volatile: &[], types: Some(types), pointer_bytes: 4 };
        let unit = build(&ctx, "me", "void me(void) {}", &[], &[]);
        assert!(unit.contains("typedef unsigned char C;"));
        assert!(unit.contains("typedef struct D D;"));
    }

    #[test]
    fn odd_widths_are_declared_unless_something_is_reached_through_them() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let unit = build(&ctx, "me", "void me(void) { undefined7 a; uint3 b; int5 *p; }", &[], &[]);
        assert!(unit.contains("typedef unsigned long long undefined7;"));
        // Seven bytes written through a pointer would become eight.
        assert!(!unit.contains(" int5;"));
    }

    #[test]
    fn a_global_is_found_under_the_name_the_c_prints() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let globals = [global("PTR_s_x_c0+0x10_c1", "0xc1", "undefined *", 8)];
        let unit = build(&ctx, "me", "void me(void) { f(PTR_s_x_c0_0x10_c1); }", &globals, &[]);
        assert!(unit.contains("#define PTR_s_x_c0_0x10_c1 (*(__typeof__(undefined *) *)0xc1UL)"));
    }

    #[test]
    fn a_six_byte_local_in_the_stack_block_is_read_byte_by_byte() {
        // no C type is six bytes, and an eight-byte read would take two of the next local
        let out = one_frame("void f(void)\n\n{\n  undefined6 uStack_ce;\n  undefined1 auStack_d0 [2];\n  \n  x = uStack_ce;\n}\n");
        let byte = |at: u32, shift: u32| format!("((unsigned long long)((unsigned char *)stack_block)[{at}] << {shift})");
        let low = out.split("#define uStack_ce ").nth(1).and_then(|s| s.lines().next()).unwrap_or_default().to_owned();
        assert_eq!(low, format!("({} | {} | {} | {} | {} | {})", byte(2, 40), byte(3, 32), byte(4, 24), byte(5, 16), byte(6, 8), byte(7, 0)));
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
        assert!(unit.contains("x = GET3((char *)&uStack_8 + 1);"));
        // widened by a signed cast, the piece is signed
        let unit = build(&ctx, "me", "void me(void) { x = (int)uStack_8._2_2_; y = (uint)uStack_8._2_2_; }", &[], &[]);
        assert!(unit.contains("x = (int)(*(short *)((char *)&uStack_8 + 2)); y = (uint)(*(ushort *)((char *)&uStack_8 + 2));"));
    }

    #[test]
    fn a_register_printed_as_two_halves_is_the_register() {
        let c = "setCopReg(0,CONCAT44(uRegister000020e8,TagHi),x); y = CONCAT44(uRegister00002060,Status); z = CONCAT44(a,b);";
        assert_eq!(whole_registers(c), "setCopReg(0,TagHi,x); y = Status; z = CONCAT44(a,b);");
    }

    #[test]
    fn every_coprocessor_register_ghidra_names_is_declared() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let c = "void me(void) { x = HWREna + cop0_reg21 + cop0_reg22 + Debug + DEPC + PerfCnt + DESAVE; }";
        let unit = build(&ctx, "me", c, &[], &[]);
        for name in ["HWREna", "cop0_reg21", "cop0_reg22", "Debug", "DEPC", "PerfCnt", "DESAVE"] {
            assert!(unit.contains(&format!("extern volatile unsigned long long {name};")), "{name}");
        }
    }

    #[test]
    fn an_untyped_global_is_as_wide_as_any_routine_takes_pieces_of_it() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let symbol = || vec![global("DAT_81000000", "0x81000000", "undefined", 1)];
        let (mut reads, mut writes) = (symbol(), symbol());
        let c = "void me(void) { x = (byte)DAT_81000000; }";
        widen(vec![(c, &mut reads), ("void other(void) { DAT_81000000._3_1_ = 1; }", &mut writes)]);
        let unit = build(&ctx, "me", c, &reads, &[]);
        assert!(unit.contains("#define DAT_81000000 (*(__typeof__(undefined4) *)0x81000000UL)"));
    }

    #[test]
    fn a_global_that_holds_a_pointer_keeps_its_pointer_type() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let access = Access { address: "0x81000000".into(), size: 4, ty: Some("code *".into()), signed: false };
        let unit = build(&ctx, "me", "void me(void) { (*_DAT_81000000)(); }", &[], &[access]);
        assert!(unit.contains("#define _DAT_81000000 (*(__typeof__(code *) *)0x81000000U)"));
    }

    #[test]
    fn an_access_wider_than_a_named_symbol_is_declared_at_its_width() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let access = Access { address: "0x81000000".into(), size: 8, ty: None, signed: true };
        let unit = build(&ctx, "me", "void me(void) { __gp_1 = 0; }", &[global("_gp_1", "0x81000000", "undefined", 1)], &[access]);
        assert!(unit.contains("#define __gp_1 (*(__typeof__(longlong) *)0x81000000UL)"), "{unit}");
    }

    #[test]
    fn a_call_with_more_arguments_than_the_routine_declares_goes_through_a_pointer() {
        let signatures = BTreeMap::from([("h", "long h(void)"), ("g", "void g(int a,char *b)"), ("p", "int p(char *a,...)")]);
        let c = "x = h(a,g(1,f(2,3)),\")\"); g(1,2,3); p(1,2,3); h(); ah(1);";
        let want = "x = (*(code *)h)(a,g(1,f(2,3)),\")\"); (*(code *)g)(1,2,3); p(1,2,3); h(); ah(1);";
        assert_eq!(surplus_arguments(c, "me", &signatures), want);
    }

    #[test]
    fn a_name_printed_with_characters_no_identifier_has_is_respelled() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let globals = [global("PTR_s_[n<N>|m]_c1", "0xc1", "undefined *", 8)];
        let unit = build(&ctx, "me", "void me(void) { f(PTR_s__n<N>_m__c1 + 1); if (a<b) g(); }", &globals, &[]);
        assert!(unit.contains("f(PTR_s__n_N__m__c1 + 1); if (a<b) g();"));
        assert!(unit.contains("#define PTR_s__n_N__m__c1 (*"));
    }

    #[test]
    fn a_switch_table_reference_uses_its_exported_global_name() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let globals = [global("switchdataD_4000", "0x4000", "pointer", 8)];
        let unit = build(&ctx, "me", "long me(void) { return (long)&switchD_1000::switchdataD_4000; }", &globals, &[]);
        assert!(unit.contains("#define switchdataD_4000"));
        assert!(unit.contains("return (long)&switchdataD_4000;"));
    }

    #[test]
    fn a_part_of_an_element_or_of_three_bytes_is_addressed_by_byte() {
        let none = BTreeSet::new();
        assert_eq!(subfields("x = a[i + 1]._0_1_;", &none), "x = (*(uchar *)((char *)&a[i + 1] + 0));");
        assert_eq!(subfields("  s._1_3_ = (uint3)b << 0x10;\n", &none), "  PUT3((char *)&s + 1, (uint3)b << 0x10);\n");
        assert_eq!(subfields("y = CONCAT13(1,s._1_3_);", &none), "y = CONCAT13(1,GET3((char *)&s + 1));");
    }

    #[test]
    fn a_six_byte_piece_is_read_byte_by_byte() {
        // an eight-byte read at offset 2 is misaligned, and its low six bytes are the wrong ones
        let byte = |at: u32, shift: u32| format!("((unsigned long long)((unsigned char *)&s)[{at}] << {shift})");
        let want = format!("y = CONCAT26(h,({} | {} | {} | {} | {} | {}));", byte(2, 40), byte(3, 32), byte(4, 24), byte(5, 16), byte(6, 8), byte(7, 0));
        assert_eq!(subfields("y = CONCAT26(h,s._2_6_);", &BTreeSet::new()), want);
    }

    #[test]
    fn a_constant_stored_as_characters_is_stored_as_a_word() {
        let c = "*(char (*) [4])(p + 1) = (char  [4])0x69646500;";
        assert_eq!(whole_arrays(c), "*(uint *)(p + 1) = (uint)0x69646500;");
    }

    #[test]
    fn an_array_stored_whole_is_stored_as_a_word() {
        let c = "  acStack_c = (char  [4])x;\n";
        assert_eq!(whole_arrays(c), "  *(uint *)acStack_c = (uint)x;\n");
    }

    #[test]
    fn an_address_typed_as_a_short_array_is_a_word() {
        let c = "f((long)(uchar  [8])0xffffffff9fc93b38,(void *)(uint  [2])0xffffffff9fc969e8,(ushort  [2])x,(uchar  [6])y);";
        assert_eq!(whole_arrays(c), "f((long)(ulonglong)0xffffffff9fc93b38,(void *)(ulonglong)0xffffffff9fc969e8,(uint)x,(uchar  [6])y);");
    }

    #[test]
    fn a_field_the_body_calls_through_is_code() {
        let types = "struct s {\n    void *op;\n    void *data;\n};\n";
        let out = nameable_structs(types, "(*p->op)(1); free(p->data);");
        assert!(out.contains("    code *op;\n    void *data;\n"), "{out}");
    }

    #[test]
    fn a_piece_of_a_shared_stack_array_is_reached_from_its_name() {
        let c = "void me(void)\n\n{\n  byte abStack_8 [8];\n  uint uStack_c;\n  \n  x = abStack_8._0_2_ + uStack_c._1_1_;\n}\n";
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let unit = build(&ctx, "me", c, &[], &[]);
        assert!(unit.contains("((char *)abStack_8 + 0)") && unit.contains("((char *)&uStack_c + 1)"), "{unit}");
    }

    #[test]
    fn an_unsigned_byte_is_compared_with_the_byte_it_holds() {
        let c = "  UCHAR *p;\n  char *q;\n  if ((*p != -1) && (*q != -1)) {\n";
        assert!(unsigned_bytes(c).contains("(*p != 0xff) && (*q != -1)"));
    }

    #[test]
    fn a_short_character_array_is_copied_and_compared_as_its_word() {
        let c = "  char acVar5 [4];\n  acVar5 = pad_1;\n  if (acVar5 == (uint)0x0) {\n";
        let out = array_words(c, &[global("pad_1", "0x81000000", "char[4]", 4)]);
        assert!(out.contains("  *(uint *)acVar5 = *(uint *)pad_1;\n  if (*(uint *)acVar5 == (uint)0x0) {"), "{out}");
    }

    #[test]
    fn an_array_pointer_copy_moves_the_word_at_its_destination() {
        let c = "  char (*p) [8];\n  char (*q) [4];\n  *p = value;\n  *q = value;\n  use(*p + 8);\n";
        let want = "  char (*p) [8];\n  char (*q) [4];\n  *(ulonglong *)*p = *(ulonglong *)value;\n  *q = value;\n  use(*p + 8);\n";
        assert_eq!(array_words(c, &[global("value", "0x1000", "char[8]", 8)]), want);
    }

    #[test]
    fn a_value_ghidra_types_as_code_is_a_byte() {
        let c = "  undefined1 uStack_f0;\n  uStack_f0 = (code)0x25;\n  (*(code *)a1)();\n";
        assert_eq!(byte_pointers(c), "  undefined1 uStack_f0;\n  uStack_f0 = (undefined1)0x25;\n  (*(code *)a1)();\n");
    }

    #[test]
    fn a_local_ghidra_types_as_code_is_a_byte() {
        let c = "  code cVar7;\n  code *pcVar8;\n  cVar7 = (code)(*pcVar8)();\n";
        assert_eq!(byte_pointers(c), "  undefined1 cVar7;\n  code *pcVar8;\n  cVar7 = (undefined1)(*pcVar8)();\n");
    }

    #[test]
    fn a_call_through_data_calls_it_as_code() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let globals = [global("table", "0x81000000", "pointer[8]", 32), global("hook", "0x81000100", "undefined *", 4)];
        let c = "void me(void *a1) { (*a1)(1); (*hook)(); x = (*table[i + 1])(); (*(code *)b)(); (*other)(); (*table[0xe])\n      (1); (*table[2])(*(int *)p); }";
        let unit = build(&ctx, "me", c, &globals, &[]);
        assert!(unit.contains("(*(code *)a1)(1); (*(code *)hook)(); x = (*(code *)table[i + 1])(); (*(code *)b)(); (*other)(); (*(code *)table[0xe])\n      (1);"));
        assert!(unit.contains("(*(code *)table[2])(*(int *)p);"));
    }

    #[test]
    fn calls_through_opaque_local_pointers_use_code_casts() {
        let c = "void me(void)\n{\n  void *target;\n  void **table;\n  (*target)(1);\n  (*table[2])(*(int *)p);\n  (*table)(3);\n}";
        let unit = called_data(c, &BTreeSet::new());
        assert!(unit.contains("(*(code *)target)(1);\n  (*(code *)table[2])(*(int *)p);\n  (*table)(3);"));
    }

    #[test]
    fn a_pointer_table_call_keeps_a_nested_index() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let globals = [global("table", "0x81000000", "void *[4]", 32)];
        let c = "void me(int *slots) { consume(table[slots[0]]); (*table[slots[0] * 5])\n  (1); }";
        let unit = build(&ctx, "me", c, &globals, &[]);
        assert!(unit.contains("consume(table[slots[0]]); (*(code *)table[slots[0] * 5])\n  (1);"));
    }

    #[test]
    fn a_built_in_string_copy_is_defined() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let unit = build(&ctx, "me", "void me(char *d) { builtin_strncpy(d,\"ab\",3); }", &[], &[]);
        assert!(unit.contains("static void builtin_strncpy(volatile char *to, const char *from, unsigned int n)"));
    }

    #[test]
    fn three_byte_moves_are_declared_before_they_are_used() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 4 };
        let unit = build(&ctx, "me", "void me(void) { s._1_3_ = 1; }", &[], &[]);
        assert!(unit.find("#define PUT3").unwrap() < unit.find("PUT3((char").unwrap());
    }

    #[test]
    fn concat_masks_odd_widths() {
        assert!(helper("CONCAT31").unwrap().contains("& 0xffffffULL) << 8"));
        assert!(helper("SUB41").unwrap().starts_with("#define SUB41(x, n) ((uchar)"));
        assert_eq!(helper("CONCAT88"), None);
        assert_eq!(helper("DAT_81000000"), None);
    }

    #[test]
    fn a_piece_of_a_global_is_declared_at_its_offset() {
        assert_eq!(made_up("DAT_81060bf0_1"), Some((0x8106_0bf1, false)));
        assert_eq!(made_up("_DAT_81060bf0_12"), Some((0x8106_0bfc, false)));
        assert_eq!(made_up("iRam81060bf0"), Some((0x8106_0bf0, true)));
    }

    #[test]
    fn a_variadic_routine_keeps_its_ellipsis_and_the_registers_it_reads_stay_locals() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let c = "long me(long a0,...)\n\n{\n  undefined8 in_a1;\n  \n  return in_a1;\n}\n";
        let unit = build(&ctx, "me", c, &[], &[]);
        assert!(unit.contains("long me(long a0,...)") && unit.contains("  undefined8 in_a1;\n"), "{unit}");
    }

    #[test]
    fn a_wider_write_over_a_stack_local_reaches_the_ones_after_it() {
        let c = "void f(void)\n\n{\n  uint local_a08;\n  ushort uStack_a04;\n  \n  _local_a08 = str_130f67d0._8_8_;\n}\n";
        let out = one_frame(c);
        assert!(out.contains("#define _local_a08 (*(ulonglong *)((char *)stack_block + 0))\n"), "{out}");
        assert!(out.contains("#define uStack_a04 (*(ushort *)((char *)stack_block + 4))\n"), "{out}");
    }

    #[test]
    fn a_three_byte_stack_alias_preserves_the_following_byte() {
        let signatures = BTreeMap::new();
        let ctx = Context { signatures: &signatures, volatile: &[], types: None, pointer_bytes: 8 };
        let c = "uint me(void)\n\n{\n  uchar local_53;\n  ushort local_52;\n  \n  _local_53 = CONCAT12(1, 0x2345);\n  return CONCAT13(0, _local_53);\n}\n";
        let unit = build(&ctx, "me", c, &[], &[]);
        assert!(unit.contains("PUT3((char *)stack_block + 5, CONCAT12(1, 0x2345));"), "{unit}");
        assert!(unit.contains("#define _local_53 GET3((char *)stack_block + 5)"), "{unit}");
        assert!(unit.contains("return CONCAT13(0, _local_53);"), "{unit}");
        assert!(unit.contains("#define local_52 (*(ushort *)((char *)stack_block + 6))"), "{unit}");
    }

    #[test]
    fn an_unused_unique_assignment_still_evaluates_its_value() {
        let c = "  unique0x123 = read_value();\n  unique0x1234 = 2;\n  return unique0x1234;\n";
        assert_eq!(discard_unused_unique(c), "  (void)(read_value());\n  unique0x1234 = 2;\n  return unique0x1234;\n");
    }

    #[test]
    fn stack_pieces_keep_the_places_they_had() {
        let c = "void f(void)\n\n{\n  int i;\n  char acStack_5e [10];\n  undefined1 uStack_54;\n  char *pcStack_10;\n  int local_8;\n  \n  acStack_5e[i] = uStack_54;\n  return uStack_54;\n}\n";
        let want = "void f(void)\n\n{\n  int i;\n  undefined8 stack_block [16];\n#define acStack_5e ((char *)((char *)stack_block + 2))\n#define uStack_54 (*(undefined1 *)((char *)stack_block + 12))\n#define pcStack_10 (*(char * *)((char *)stack_block + 80))\n#define local_8 (*(int *)((char *)stack_block + 88))\n  \n  acStack_5e[i] = uStack_54;\n  return uStack_54;\n}\n";
        assert_eq!(one_frame(c), want);
        // the engine turns a variadic routine's first argument slot into its va_list
        let c = "void p(char *a0,...)\n\n{\n  undefined4 uStackX_4;\n  \n  uStackX_4 = 0;\n  q(&uStackX_4);\n}\n";
        assert_eq!(one_frame(c), c);
        // scalars alone stay ordinary locals
        let c = "void g(void)\n\n{\n  int iStack_8;\n  int iStack_c;\n  \n  iStack_8 = iStack_c;\n}\n";
        assert_eq!(one_frame(c), c);
    }

    #[test]
    fn a_constant_that_is_a_routines_address_names_it() {
        let routines = BTreeMap::from([(0xbfc3_cda8, "out")]);
        let c = "  vprf(-0x603c3258,a1,0x9fc3cda8U,0xbfc3cda8,0x3cda8,-0x603c3254);\n  case 0x9fc3cda8:\n";
        let want = "  vprf((int)out,a1,(int)out,(int)out,0x3cda8,-0x603c3254);\n  case 0x9fc3cda8:\n";
        assert_eq!(name_code_addresses(c, &routines), want);
    }

    #[test]
    fn a_routine_that_never_sign_extends_a_halfword_widens_it_unsigned() {
        let c = "x = (long)(short)a1; y = (short)a2;";
        // lhu; then lh, and sra and dsra32 by 16
        assert_eq!(unsigned_halves(c, &[0x9646_0000]), "x = (long)(ushort)a1; y = (short)a2;");
        for extending in [0x8646_0000, 0x0006_3403, 0x0006_343f] {
            assert_eq!(unsigned_halves(c, &[extending]), c);
        }
    }

    #[test]
    fn two_stack_parameters_used_as_one_are_two_words() {
        let c = "void f(uint a4,uint a5)\n{\n  _a4 = g(a4,\n          a5);\n  x = _a4;\n  y = b_a4;\n}\n";
        let want = "void f(uint a4,uint a5)\n{\n  { ulonglong pair = g(a4,\n          a5); a4 = (uint)(pair >> 0x20); a5 = (uint)pair; }\n  x = CONCAT44(a4,a5);\n  y = b_a4;\n}\n";
        assert_eq!(parameter_pairs(c), want);
        assert_eq!(parameter_pairs("x = _a4;"), "x = _a4;");
    }

    #[test]
    fn a_routine_of_single_floats_has_single_constants() {
        let c = "x = (float)a1 * 4.656613e-10 - 0.5; s = \"0.5 1.0\"; y = 0x1e5 + 10 + a1.b2 + 1e+20;";
        let want = "x = (float)a1 * 4.656613e-10f - 0.5f; s = \"0.5 1.0\"; y = 0x1e5 + 10 + a1.b2 + 1e+20f;";
        // mul.s f0,f2,f4
        assert_eq!(single_constants(c, &[0x4604_1002]), want);
        // cvt.d.s f0,f2, then mul.d f0,f2,f4
        assert_eq!(single_constants(c, &[0x4600_1021]), c);
        assert_eq!(single_constants(c, &[0x4624_1002]), c);
    }

    #[test]
    fn a_routine_that_never_sign_extends_has_unsigned_chars() {
        let c = "void p(char *a0,char a4)\n\n{\n  char c;\n  char ac [4];\n  c = (char)*a0;\n}\n";
        let want = "void p(char *a0,byte a4)\n\n{\n  byte c;\n  char ac [4];\n  c = (char)*a0;\n}\n";
        // lbu a2,0(s2)
        assert_eq!(unsigned_chars(c, &[0x9246_0000]), want);
        // lb v0,0(a0), or sll then sra by 24
        assert_eq!(unsigned_chars(c, &[0x8082_0000]), c);
        assert_eq!(unsigned_chars(c, &[0x0002_1603]), c);
        assert_eq!(unsigned_chars("x = (ulong)(char)a0;", &[0x9246_0000]), "x = (ulong)(byte)a0;");
        assert_eq!(unsigned_chars("x = (short)(char)a0;", &[0x9246_0000]), "x = (short)(byte)a0;");
        let compare = "  char saved;\n  saved = *(char *)p;\n  return *(char *)q == saved;";
        let unsigned_compare = "  byte saved;\n  saved = *(byte *)p;\n  return *(byte *)q == saved;";
        assert_eq!(unsigned_chars(compare, &[0x9246_0000]), unsigned_compare);
        assert_eq!(unsigned_chars(compare, &[0x8082_0000]), compare);
        // dsra32 by 24 extends the byte through all 64 bits
        assert_eq!(unsigned_chars(c, &[0x0006_363f]), c);
    }

    #[test]
    fn a_switch_on_cached_addresses_matches_uncached_labels() {
        let c = "  switch(*(uint *)(i * 4 + -0x603abed4) & 0xfffffffe) {\n  case 0xbfc3d2fc:\n    break;\n  }\n";
        assert!(aliased_cases(c).starts_with("  switch(*(uint *)(i * 4 + -0x603abed4) & 0xfffffffe | 0x20000000) {\n"));
        // index labels are left as they are
        let c = "  switch(n) {\n  case 0x1:\n    break;\n  }\n";
        assert_eq!(aliased_cases(c), c);
    }

    #[test]
    fn the_smallest_integers_stay_signed() {
        let c = "if (-0x80000000 < a0 && b == -0x8000000000000000) x = y - 0x80000000; z = -0x800000001;";
        assert_eq!(
            minimum_integers(c),
            "if ((-0x7fffffff - 1) < a0 && b == (-0x7fffffffffffffffLL - 1)) x = y - 0x80000000; z = -0x800000001;"
        );
    }

    #[test]
    fn a_code_pointer_is_cut_to_an_integer_through_long() {
        let c = "  code *pcVar7;\n  pcVar7 = (code *)(long)((int)pcVar7 + 1);\n  x = (uint)pcVar7 & (uint)pcVar70;\n";
        assert_eq!(code_casts(c), "  code *pcVar7;\n  pcVar7 = (code *)(long)((int)(long)pcVar7 + 1);\n  x = (uint)(long)pcVar7 & (uint)pcVar70;\n");
    }

    #[test]
    fn a_register_moved_only_as_a_word_is_declared_as_one() {
        let unit = "extern volatile unsigned long long TagLo;\nextern volatile unsigned long long TagHi;\nextern volatile unsigned long long Status;\nx = Status._4_4_;\n";
        // mfc0 v0,TagLo; dmfc0 v1,TagHi; mtc0 a0,Status
        let out = word_registers(unit, &[0x4002_e000, 0x4023_e800, 0x4084_6000]);
        assert!(out.contains("extern volatile unsigned int TagLo;"), "{out}");
        assert!(out.contains("extern volatile unsigned long long TagHi;"), "{out}");
        assert!(out.contains("extern volatile unsigned long long Status;"), "a piece past the word is read: {out}");
    }

    #[test]
    fn a_tlb_read_is_one_instruction() {
        let c = "  EntryHi = TLB_read_indexed_entryHi(Index);\n  TLB_read_indexed_entryHi(Index);\n  EntryLo0 = TLB_read_indexed_entryLo0(Index);\n  PageMask = TLB_read_indexed_entryPageMask(Index);\n  x = TLB_read_indexed_entryLo1(Index);\n";
        assert_eq!(tlb_operations(c), "  TLB_read_indexed_entry(Index);\n  TLB_read_indexed_entry(Index);\n  x = TLB_read_indexed_entryLo1(Index);\n");
    }

    #[test]
    fn a_tlb_probe_reads_entry_hi_and_writes_index_in_hardware() {
        let c = "  Index = TLB_probe_for_matching_entry(a0 & mask | (long)a1);\n  return Index._4_4_;\n";
        let expected = "  setCopReg(0,EntryHi,a0 & mask | (long)a1);\n  TLB_probe_for_matching_entry(0);\n  return Index._4_4_;\n";
        assert_eq!(tlb_operations(c), expected);
    }

    #[test]
    fn every_struct_tag_names_a_type() {
        let types = "struct _C {\n    int a;\n};\ntypedef struct _C C;\nstruct unit {\n    int b;\n};\nstruct _M;\ntypedef struct _M M;\n";
        let out = nameable_structs(types, "");
        for line in ["typedef struct _C C;", "typedef struct _C _C;", "typedef struct unit unit;", "typedef unsigned char M;", "typedef unsigned char _M;"] {
            assert!(out.lines().any(|l| l == line), "missing {line:?} in\n{out}");
        }
    }
}
