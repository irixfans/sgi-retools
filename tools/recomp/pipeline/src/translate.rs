//! Stage 4: run c2rust over one translation unit per routine and sort the failures by cause.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::Image;
use crate::facts::parse_hex;
use crate::unit::{self, Access, Global};

/// The patched transpiler (jamesb/c2rust, branch sgi-volatile).
const C2RUST_IMAGE: &str = "localhost/c2rust-sgi-volatile";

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
        "o32" => "--target=mips-unknown-linux-gnu -march=mips3 -mabi=32 -ffreestanding -w -Wno-int-conversion -Wno-incompatible-function-pointer-types",
        "n64" => "--target=mips64-unknown-linux-gnuabi64 -march=mips4 -ffreestanding -w -Wno-int-conversion -Wno-incompatible-function-pointer-types",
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
    let export: Export = serde_json::from_str(&std::fs::read_to_string(ghidra.join("decompile.json")).context("run the ghidra stage first")?)?;
    let signatures: BTreeMap<&str, &str> = export.functions.iter().map(|f| (f.name.as_str(), f.signature.as_str())).collect();
    let by_address: HashMap<u64, &Function> = export.functions.iter().map(|f| Ok((parse_hex(&f.address)?, f))).collect::<Result<_>>()?;
    let context = unit::Context { signatures: &signatures, volatile, types, pointer_bytes: if image.abi == "n64" { 8 } else { 4 } };

    let out = work.join("rust");
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    std::fs::create_dir_all(&out)?;
    let routines: Vec<&Row> = results.routines.iter().filter(|r| r.status == "ok").collect();
    for row in &routines {
        let f = by_address[&parse_hex(&row.address)?];
        let c = f.c.as_deref().context("an ok routine has no C")?;
        let file = format!("r_{}.c", &row.address[2..]);
        std::fs::write(out.join(&file), unit::build(&context, &f.name, c, &f.globals, &f.accesses))?;
        let db = out.join("db").join(&file);
        std::fs::create_dir_all(&db)?;
        std::fs::write(db.join("compile_commands.json"), compile_db(&file, &image.abi)?.to_string())?;
    }
    // Without "none", c2rust turns a global's macro into a `const` that reads memory at compile time.
    let script = format!(
        "ls r_*.c | PATH=/opt/c2rust-sgi:$PATH xargs -P{jobs} -I F sh -c \
         'c2rust transpile --overwrite-existing --translate-const-macros none db/F/compile_commands.json > F.log 2>&1 || true'"
    );
    let status = Command::new("podman")
        .args(["run", "--rm", "--network", "none", "--userns=keep-id", "--security-opt", "label=disable", "--memory", "16g"])
        .args(["--memory-swap", "16g", "-e", "HOME=/tmp", "-w", "/w", "-v"])
        .arg(format!("{}:/w", out.display()))
        .args([C2RUST_IMAGE, "sh", "-c", &script])
        .status()?;
    if !status.success() {
        bail!("the c2rust container failed: {status}");
    }

    let mut causes: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut ok = 0;
    for row in &routines {
        let stem = format!("r_{}", &row.address[2..]);
        let translated = std::fs::read_to_string(out.join(format!("{stem}.rs"))).is_ok_and(|rs| defines(&rs, &row.name));
        let detail = (!translated).then(|| cause(&std::fs::read_to_string(out.join(format!("{stem}.c.log"))).unwrap_or_default()));
        match &detail {
            None => ok += 1,
            Some(d) => *causes.entry(d.clone()).or_default() += 1,
        }
        rows.push(json!({"address": row.address, "name": row.name, "status": if translated { "ok" } else { "failed" }, "detail": detail}));
    }
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&json!({"routines": rows, "causes": causes}))?)?;
    println!("translated {ok} of {} decompiled routines", routines.len());
    let mut causes: Vec<_> = causes.into_iter().collect();
    causes.sort_by(|a, b| b.1.cmp(&a.1));
    for (cause, n) in causes.iter().take(15) {
        println!("  {n:5}  {cause}");
    }
    Ok(())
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
    fn a_declaration_is_not_a_definition() {
        assert!(defines("pub unsafe extern \"C\" fn f(a: i32) -> i32 { a }", "f"));
        assert!(!defines("extern \"C\" { fn f(a: i32) -> i32; }", "f"));
        assert!(!defines("fn ff() {}", "f"));
    }
}
