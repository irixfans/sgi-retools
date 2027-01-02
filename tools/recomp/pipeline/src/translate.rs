//! Stage 4: run c2rust over one translation unit per routine and sort the failures by cause.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::asm;
use crate::config::Image;
use crate::facts::parse_hex;
use crate::second::load_image;
use crate::unit::{self, Access, Global};

/// The recipes of the images the stage runs in (tools/recomp/c2rust and tools/recomp/typecheck).
const C2RUST_FILES: &[(&str, &str)] = &[("Containerfile", include_str!("../../c2rust/Containerfile"))];
const TYPECHECK_FILES: &[(&str, &str)] = &[
    ("Containerfile", include_str!("../../typecheck/Containerfile")),
    ("sysroot.sh", include_str!("../../typecheck/sysroot.sh")),
    ("typecheck.sh", include_str!("../../typecheck/typecheck.sh")),
];

/// The image for a recipe, tagged by its contents and built if it is not there yet.
fn image_of(name: &str, files: &[(&str, &str)], work: &Path) -> Result<String> {
    let mut hasher = DefaultHasher::new();
    files.hash(&mut hasher);
    let image = format!("localhost/{name}:{:016x}", hasher.finish());
    if Command::new("podman").args(["image", "exists", &image]).status()?.success() {
        return Ok(image);
    }
    let context = work.join(format!("{name}-image"));
    std::fs::create_dir_all(&context)?;
    for (file, text) in files {
        std::fs::write(context.join(file), text)?;
    }
    if !Command::new("podman").args(["build", "-q", "-t", &image]).arg(&context).status()?.success() {
        bail!("building the {name} image failed");
    }
    remove_replaced(name, &image)?;
    Ok(image)
}

/// Older recipes of an image, so that the shared store holds one of each. Hand-made tags stay.
fn replaced<'a>(listed: &'a str, current: &str) -> Vec<&'a str> {
    listed.lines().filter(|t| *t != current && t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit())).collect()
}

fn remove_replaced(name: &str, image: &str) -> Result<()> {
    let repository = format!("localhost/{name}");
    let listed = Command::new("podman").args(["images", "--format", "{{.Tag}}", &repository]).output()?;
    let current = image.rsplit(':').next().unwrap_or_default();
    for tag in replaced(&String::from_utf8_lossy(&listed.stdout), current) {
        // podman refuses while a container still uses it, and the next build tries again
        Command::new("podman").args(["rmi", &format!("{repository}:{tag}")]).status()?;
    }
    Ok(())
}

/// Runs a container without network, with `dir` as `/w`.
fn in_container(image: &str, dir: &Path, command: &[&str]) -> Result<()> {
    let status = Command::new("podman")
        .args(["run", "--rm", "--network", "none", "--userns=keep-id", "--security-opt", "label=disable", "--memory", "16g"])
        .args(["--memory-swap", "16g", "-e", "HOME=/tmp", "-w", "/w", "-v"])
        .arg(format!("{}:/w", dir.display()))
        .arg(image)
        .args(command)
        .status()?;
    if !status.success() {
        bail!("the {image} container failed: {status}");
    }
    Ok(())
}

/// c2rust renames a C `main` to `main_0`; the routine keeps the name its callers use.
fn restore_main(rs: &str) -> String {
    rs.replace("main_0(", "main(")
}

/// Why a routine did not make it through, or None when its Rust type-checks.
fn failure(name: &str, rs: Option<&str>, c2rust_log: &str, typed: bool, rustc_log: &str) -> Option<String> {
    // c2rust leaves out what clang could not parse and still writes the routine.
    if !rs.is_some_and(|rs| defines(rs, name)) || c2rust_log.contains(": error: ") {
        return Some(cause(c2rust_log));
    }
    if typed {
        return None;
    }
    let line = rustc_log.lines().find_map(|l| l.strip_prefix("error")).unwrap_or(": no error message");
    let (code, message) = match line.strip_prefix('[').and_then(|l| l.split_once("]: ")) {
        Some((code, message)) => (format!("rustc {code}"), message),
        None => ("rustc".to_owned(), line.trim_start_matches(": ")),
    };
    // Names between backticks differ per routine; drop them so equal causes count together.
    let message: String = message.split('`').enumerate().map(|(i, part)| if i % 2 == 1 { "`_`" } else { part }).collect();
    Some(format!("{code}: {message}"))
}

#[derive(Deserialize)]
struct Export {
    functions: Vec<Function>,
}

#[derive(Deserialize)]
struct Function {
    name: String,
    address: String,
    #[serde(default)]
    signature: String,
    c: Option<String>,
    #[serde(default)]
    globals: Vec<Global>,
    #[serde(default)]
    accesses: Vec<Access>,
}

#[derive(Deserialize)]
struct Results {
    routines: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    address: String,
    name: String,
    status: String,
}

fn clang_flags(abi: &str) -> Result<&'static str> {
    // c2rust parses for the host otherwise, which changes `long` and pointer sizes.
    Ok(match abi {
        "o32" => "--target=mips-unknown-linux-gnu -march=mips3 -mabi=32 -ffreestanding -funsigned-char -w -Wno-int-conversion -Wno-incompatible-function-pointer-types",
        "n64" => "--target=mips64-unknown-linux-gnuabi64 -march=mips4 -ffreestanding -funsigned-char -w -Wno-int-conversion -Wno-incompatible-function-pointer-types",
        other => bail!("unknown abi {other}"),
    })
}

/// The compile database c2rust reads for one unit, as the container sees it.
fn compile_db(file: &str, abi: &str) -> Result<Value> {
    let path = format!("/w/{file}");
    let mut arguments = vec!["clang", "-c", path.as_str()];
    arguments.extend(clang_flags(abi)?.split(' '));
    Ok(json!([{"directory": "/w", "file": path, "arguments": arguments}]))
}

/// The first compiler error with its names and numbers removed, so equal causes count together.
pub fn cause(log: &str) -> String {
    let line = log
        .lines()
        .find_map(|l| l.split_once("error: ").map(|(_, m)| m))
        .or_else(|| log.lines().find(|l| l.contains("panicked")))
        .unwrap_or("no output and no error message");
    let mut out = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                if quoted {
                    out.push_str("'_'");
                }
            }
            _ if quoted => {}
            c if c.is_ascii_digit() => {
                if !out.ends_with('N') {
                    out.push('N');
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn run(image: &Image, volatile: &[(u64, u64)], types: Option<&str>, work: &Path, jobs: usize) -> Result<()> {
    let ghidra = work.join("ghidra");
    let results: Results = serde_json::from_str(&std::fs::read_to_string(ghidra.join("results.json"))?)?;
    let mut export: Export = serde_json::from_str(&std::fs::read_to_string(ghidra.join("decompile.json")).context("run the ghidra stage first")?)?;
    unit::widen(export.functions.iter_mut().filter_map(|f| Some((f.c.as_deref()?, &mut f.globals))).collect());
    let loaded = load_image(&work.join("unpack"), &image.image)?.0;
    let words = words(&export.functions, |a| loaded.word(a))?;
    let sources = sources(&export.functions, &words);
    // The decompiled header can differ from the recorded prototype, and callers must match it.
    let headers: Vec<Option<String>> = export.functions.iter().map(|f| sources.get(&f.address).and_then(|c| header(c))).collect();
    let signatures: BTreeMap<&str, &str> = export
        .functions
        .iter()
        .zip(&headers)
        .map(|(f, h)| {
            let bodies = export.functions.iter().filter_map(|f| f.c.as_deref());
            (f.name.as_str(), callers_see(h.as_deref(), &f.signature, &f.name, bodies))
        })
        .collect();
    let by_address: HashMap<u64, &Function> = export.functions.iter().map(|f| Ok((parse_hex(&f.address)?, f))).collect::<Result<_>>()?;
    let context = unit::Context { signatures: &signatures, volatile, types, pointer_bytes: if image.abi == "n64" { 8 } else { 4 } };

    let out = work.join("rust");
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    std::fs::create_dir_all(&out)?;
    let routines: Vec<&Row> = results.routines.iter().filter(|r| r.status == "ok").collect();
    // A 32-bit image passes its code addresses around as integers.
    let code: BTreeMap<u32, &str> = match image.abi.as_str() {
        "o32" => by_address.iter().map(|(at, f)| (*at as u32 | 0x2000_0000, f.name.as_str())).collect(),
        _ => BTreeMap::new(),
    };
    let gp = if image.abi == "n64" { asm::find_gp(&loaded) } else { None };
    for row in &routines {
        let at = parse_hex(&row.address)?;
        let f = by_address[&at];
        let c = sources.get(&f.address).context("an ok routine has no C")?;
        let addresses = asm::built_addresses(&loaded, words.get(&f.address).map_or(&[][..], |w| w), gp);
        let holds = |at: u64, bytes: &[u8]| loaded.read(at, bytes.len() as u64) == Some(bytes);
        let mut c = unit::image_strings(c, &addresses, holds, context.pointer_bytes);
        c = unit::split_halfwords(&c, words.get(&f.address).map_or(&[][..], |w| w));
        if image.abi == "n64" {
            c = unit::extended_arguments(&c);
        }
        let file = format!("r_{}.c", &row.address[2..]);
        let mut built = unit::build(&context, &f.name, &unit::name_code_addresses(&c, &code), &f.globals, &f.accesses);
        // a 32-bit image's rules move every register as a word already
        if image.abi == "n64" {
            built = unit::word_registers(&built, words.get(&f.address).map_or(&[][..], |w| w));
        }
        std::fs::write(out.join(&file), built)?;
        let db = out.join("db").join(&file);
        std::fs::create_dir_all(&db)?;
        std::fs::write(db.join("compile_commands.json"), compile_db(&file, &image.abi)?.to_string())?;
    }
    // Without "none", c2rust turns a global's macro into a `const` that reads memory at compile time.
    let script = format!(
        "ls r_*.c | xargs -P{jobs} -I F sh -c \
         'c2rust transpile --overwrite-existing --translate-const-macros none --disable-rustfmt db/F/compile_commands.json > F.log 2>&1 || true'"
    );
    in_container(&image_of("recomp-c2rust", C2RUST_FILES, work)?, &out, &["sh", "-c", &script])?;
    let target = if image.abi == "n64" { "mips64-unknown-linux-gnuabi64" } else { "mips-unknown-linux-gnu" };
    in_container(&image_of("recomp-typecheck", TYPECHECK_FILES, work)?, &out, &["recomp-typecheck", target, &jobs.to_string()])?;

    let mut causes: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows: Vec<Value> = Vec::new();
    let (mut ok, mut emitted) = (0, 0);
    for row in &routines {
        let stem = format!("r_{}", &row.address[2..]);
        let read = |suffix: &str| std::fs::read_to_string(out.join(format!("{stem}{suffix}")));
        let mut rs = read(".rs").ok();
        // callers are renamed as well as the routine
        if let Some(text) = rs.as_mut().filter(|t| t.contains("main_0(")) {
            *text = restore_main(text);
            std::fs::write(out.join(format!("{stem}.rs")), text.as_bytes())?;
        }
        emitted += usize::from(rs.as_deref().is_some_and(|rs| defines(rs, &row.name)));
        let typed = out.join(format!("{stem}.rs.typed")).exists();
        let c2rust_log = read(".c.log").unwrap_or_default();
        let detail = failure(&row.name, rs.as_deref(), &c2rust_log, typed, &read(".rs.rustc.log").unwrap_or_default());
        match &detail {
            None => ok += 1,
            Some(d) => *causes.entry(d.clone()).or_default() += 1,
        }
        // the checker takes the marker to mean the unit is whole
        if detail.is_some() && typed {
            std::fs::remove_file(out.join(format!("{stem}.rs.typed")))?;
        }
        let status = if detail.is_none() { "ok" } else { "failed" };
        rows.push(json!({"address": row.address, "name": row.name, "status": status, "detail": detail}));
    }
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&json!({"routines": rows, "causes": causes}))?)?;
    println!("c2rust emitted {emitted} of {} decompiled routines; {ok} type-check", routines.len());
    let mut causes: Vec<_> = causes.into_iter().collect();
    causes.sort_by(|a, b| b.1.cmp(&a.1));
    for (cause, n) in causes.iter().take(15) {
        println!("  {n:5}  {cause}");
    }
    Ok(())
}

/// `void *` is a result, not the lack of one.
pub(crate) fn is_void(header: &str) -> bool {
    header.starts_with("void ") && !header.starts_with("void *")
}

/// Whether the routine defined by `header` is void although one of `bodies` reads its result.
pub(crate) fn lost_result<'a>(header: &str, name: &str, mut bodies: impl Iterator<Item = &'a str>) -> bool {
    is_void(header) && bodies.any(|c| reads_result(c, name))
}

/// The declaration a routine's callers get: its header, unless that lost a result someone reads and the
/// recorded signature still has it, so that they compile.
fn callers_see<'a, 'b>(header: Option<&'a str>, signature: &'a str, name: &str, bodies: impl Iterator<Item = &'b str>) -> &'a str {
    match header {
        Some(h) if signature.starts_with("void ") || !lost_result(h, name, bodies) => h,
        _ => signature,
    }
}

/// Whether any call of `name` in the body is more than a statement of its own.
fn reads_result(c: &str, name: &str) -> bool {
    let Some(code) = uncommented(c) else { return false };
    let Some((_, body)) = code.split_once('{') else { return false };
    let call = format!("{name}(");
    body.match_indices(&call).any(|(at, _)| {
        let before = &body[..at];
        let word = before.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let before = before.trim_end();
        !word && !(before.is_empty() || before.ends_with([';', '{', '}', ':']))
    }) || (body.contains("extraout_v0") && left_by(body) == Some(name))
}

/// The call whose $v0 the body reads although Ghidra takes it to return nothing: the last statement call
/// before the first use of `extraout_v0`.
fn left_by(body: &str) -> Option<&str> {
    let lines = || body.trim_start().lines().map(str::trim);
    let code = lines().skip_while(|l| !l.is_empty());
    let used = code.clone().position(|l| l.contains("extraout_v0"))?;
    code.take(used).filter_map(|l| l.strip_suffix(");")?.split_once('(')).map(|(name, _)| name).filter(|n| !n.contains(' ')).last()
}

fn uncommented(c: &str) -> Option<String> {
    let mut rest = c;
    let mut code = String::new();
    while let Some((before, comment)) = rest.split_once("/*") {
        code.push_str(before);
        rest = comment.split_once("*/")?.1;
    }
    code.push_str(rest);
    Some(code)
}

/// The prototype a decompiled routine is defined with.
pub(crate) fn header(c: &str) -> Option<String> {
    let code = uncommented(c)?;
    let (head, _) = code.split_once('{')?;
    Some(head.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Each routine's instructions by address, up to the next routine.
fn words(functions: &[Function], word: impl Fn(u64) -> Option<u32>) -> Result<HashMap<&String, Vec<u32>>> {
    let starts: BTreeSet<u64> = functions.iter().map(|f| parse_hex(&f.address)).collect::<Result<_>>()?;
    functions
        .iter()
        .map(|f| {
            let at = parse_hex(&f.address)?;
            let end = starts.range(at + 1..).next().copied().unwrap_or(at + 0x1000);
            Ok((&f.address, (at..end).step_by(4).map_while(&word).collect()))
        })
        .collect()
}

/// Each routine's C by address, `char` made unsigned where the routine never sign-extends one, signed where it is ordered. Its own
/// definition and the header its callers are declared with both come from this.
fn sources<'a>(functions: &'a [Function], words: &HashMap<&String, Vec<u32>>) -> HashMap<&'a String, String> {
    functions
        .iter()
        .filter_map(|f| {
            let words = words.get(&f.address).map_or(&[][..], |w| w);
            let c = unit::negative_chars(&unit::signed_tests(f.c.as_deref()?));
            let c = unit::parameter_pairs(&unit::unsigned_halves(&unit::unsigned_chars(&c, words), words));
            Some((&f.address, unit::single_constants(&c, words)))
        })
        .collect()
}

/// Whether c2rust's output holds a definition of `name`.
fn defines(rs: &str, name: &str) -> bool {
    rs.split("fn ").skip(1).any(|s| {
        let s = s.strip_prefix("r#").unwrap_or(s);
        s.strip_prefix(name).is_some_and(|rest| rest.starts_with('(')) && s.find(['{', ';']).is_some_and(|i| s.as_bytes()[i] == b'{')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_of_address_zero_the_original_makes_type_checks() {
        // deny by default, so -A warnings leaves it on
        assert!(TYPECHECK_FILES.iter().any(|(_, text)| text.contains("-A deref_nullptr")));
    }

    #[test]
    fn a_new_image_replaces_the_older_content_tags_only() {
        let listed = "00000000000000aa\n00000000000000bb\ncheck\nkeep\n";
        assert_eq!(replaced(listed, "00000000000000bb"), ["00000000000000aa"]);
    }

    #[test]
    fn callers_keep_an_old_signature_only_for_its_result() {
        let caller = ["void f(void)\n{\n  p = get();\n}\n"];
        let see = |signature| callers_see(Some("void get(int a)"), signature, "get", caller.into_iter());
        assert_eq!(see("undefined4 get(undefined4 a)"), "undefined4 get(undefined4 a)");
        assert_eq!(see("void get(undefined4 a)"), "void get(int a)");
    }

    #[test]
    fn a_header_has_the_char_its_definition_gets() {
        let f: Function = serde_json::from_str(r#"{"name":"p","address":"0x10","c":"void p(char c)\n{\n}\n"}"#).unwrap();
        let sources = sources(std::slice::from_ref(&f), &HashMap::new());
        assert_eq!(header(&sources[&f.address]).unwrap(), "void p(byte c)");
    }

    #[test]
    fn plain_char_is_unsigned_as_irix_compilers_have_it() {
        for abi in ["o32", "n64"] {
            assert!(clang_flags(abi).unwrap().split(' ').any(|f| f == "-funsigned-char"), "{abi}");
        }
    }

    #[test]
    fn callers_declare_what_the_routine_defines() {
        let c = "\n/* WARNING: (ram,0x81) */\n\nvoid clear(ulonglong param_1,\n           int param_2)\n\n{\n  return;\n}\n";
        assert_eq!(header(c).as_deref(), Some("void clear(ulonglong param_1, int param_2)"));
        assert_eq!(header("no body"), None);
    }

    #[test]
    fn a_void_result_someone_reads_is_not_void() {
        let caller = ["void f(void)\n{\n  p = get();\n}\n"];
        assert!(lost_result("void get(void)", "get", caller.into_iter()));
        assert!(!lost_result("void * get(void)", "get", caller.into_iter()));
        // Ghidra shows a result it believes the callee never made as a register of its own
        let left = "void f(void)\n{\n  long *extraout_v0_lo;\n  \n  first();\n  get(0);\n  Status = 0;\n  *extraout_v0_lo = 0;\n}\n";
        assert_eq!(["first", "get"].map(|n| reads_result(left, n)), [false, true]);
        let c = "int f(void)\n{\n  a();\n  /* note */\n  b(1);\n  x = c();\n  if ((int)d() == 0) {\n    return e();\n  }\n}\n";
        assert_eq!(["a", "b", "c", "d", "e"].map(|n| reads_result(c, n)), [false, false, true, true, true]);
    }

    #[test]
    fn equal_causes_read_the_same() {
        let a = cause("r_1.c:12:3: error: use of undeclared identifier 'DAT_81'\n1 error generated.");
        let b = cause("r_2.c:40:9: error: use of undeclared identifier 'DAT_99'");
        assert_eq!((a.as_str(), a == b), ("use of undeclared identifier '_'", true));
    }

    #[test]
    fn the_compile_database_parses_for_the_target() {
        let db = compile_db("r_81.c", "o32").unwrap();
        assert_eq!(db[0]["file"], "/w/r_81.c");
        let args: Vec<_> = db[0]["arguments"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        assert!(args.starts_with(&["clang", "-c", "/w/r_81.c", "--target=mips-unknown-linux-gnu"]));
    }

    #[test]
    fn a_routine_counts_only_when_its_rust_type_checks() {
        let rs = Some("pub unsafe extern \"C\" fn f() {}");
        assert_eq!(failure("f", rs, "", true, ""), None);
        // c2rust drops what clang could not parse, so what is left may type-check
        let broken = "r_1.c:5:3: error: use of undeclared identifier 'x'";
        assert_eq!(failure("f", rs, broken, true, "").unwrap(), "use of undeclared identifier '_'");
        let rustc = "error[E0425]: cannot find function `missing` in this scope\n --> r_1.rs:2:5";
        assert_eq!(failure("f", rs, "", false, rustc).unwrap(), "rustc E0425: cannot find function `_` in this scope");
        assert_eq!(failure("f", None, "r_1.c:1:1: error: unknown type name 'x'", false, "").unwrap(), "unknown type name '_'");
    }

    #[test]
    fn a_declaration_is_not_a_definition() {
        assert!(defines("pub unsafe extern \"C\" fn f(a: i32) -> i32 { a }", "f"));
        assert!(!defines("extern \"C\" { fn f(a: i32) -> i32; }", "f"));
        assert!(!defines("fn ff() {}", "f"));
    }

    #[test]
    fn a_routine_called_main_keeps_its_name() {
        let rs = restore_main("pub unsafe extern \"C\" fn main_0() { main_0(); }");
        assert_eq!(rs, "pub unsafe extern \"C\" fn main() { main(); }");
        assert!(defines(&rs, "main"));
    }
}
