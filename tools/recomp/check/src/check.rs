//! Builds one translated routine for MIPS and compares it with the original over many inputs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use object::{Object, ObjectSection, ObjectSymbol};

use crate::emu::{Case, End, Recorded, Side, detail, difference, execute, mix, plausible};
use crate::unit::{self, Unit};

const TARGET: &str = "mips-unknown-linux-gnu";
/// In the same 256 MB jump region as the PROM, so calls link straight to the original addresses.
const TEXT: u32 = 0x8f00_0000;
const STUBS: u32 = 0x8e00_0000;
/// Ghidra's names for instructions that C cannot express.
const PRIVILEGED: [&str; 7] = [
    "cacheOp", "setCopReg", "SYNC", "TLB_write_indexed_entry", "TLB_write_random_entry", "TLB_read_indexed_entry",
    "TLB_probe_for_matching_entry",
];

pub struct Image {
    pub segments: Vec<(u32, Vec<u8>)>,
    /// Routine name to address and size.
    pub routines: HashMap<String, (u32, u32)>,
    pub names: HashMap<u32, String>,
    pub recorded: HashMap<u32, Vec<Recorded>>,
}

#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(tag = "status", content = "cause", rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    /// Passed, including on calls recorded from a real boot.
    PassRecorded,
    /// The cause, and where the two first part.
    Differs(String, String),
    /// Nothing could be compared.
    Unchecked(String),
}

/// What rewritten units need beyond themselves.
#[derive(Default)]
pub struct Extra {
    /// The `recomp_rt` rlib.
    runtime: Option<PathBuf>,
    /// The generated `registers.rs`, which units reach as `crate::registers`.
    registers: Option<PathBuf>,
}

impl Extra {
    pub fn build(runtime: Option<&Path>, registers: Option<&Path>, dir: &Path) -> Result<Extra> {
        let registers = registers.map(|r| r.canonicalize().with_context(|| format!("cannot read {}", r.display()))).transpose()?;
        let Some(source) = runtime else { return Ok(Extra { runtime: None, registers }) };
        let rlib = dir.join("librecomp_rt.rlib");
        tool(rustc().args(["--crate-type", "rlib", "--crate-name", "recomp_rt", "-o"]).arg(&rlib).arg(source))?;
        Ok(Extra { runtime: Some(rlib), registers })
    }
}

/// rustc for the image's ISA, without the standard library.
fn rustc() -> Command {
    let mut command = Command::new("rustc");
    command
        .args(["--sysroot", "/opt/sysroot", "--target", TARGET, "-Zcrate-attr=no_std", "--edition", "2021", "-A", "warnings"])
        .args(["-Copt-level=2", "-Crelocation-model=static", "-Ctarget-cpu=mips2", "-Ctarget-feature=+soft-float,+noabicalls"])
        .args(["-Cpanic=abort", "-Ccodegen-units=1"]);
    command
}

struct Rewrite {
    segments: Vec<(u32, Vec<u8>)>,
    entry: u32,
    text: std::ops::Range<u32>,
    stubs: HashMap<u32, String>,
}

fn tool(command: &mut Command) -> Result<()> {
    let out = command.env("RUSTC_BOOTSTRAP", "1").output().with_context(|| format!("cannot run {command:?}"))?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).lines().find(|l| l.contains("error")).unwrap_or("failed"));
    }
    Ok(())
}

fn build(source: &Path, unit: &Unit, image: &Image, extra: &Extra, dir: &Path) -> Result<Rewrite> {
    let (object_file, elf_file) = (dir.join("r.o"), dir.join("r.elf"));
    let mut compile = rustc();
    compile.args(["--extern"]).arg(format!("libc=/opt/sysroot/liblibc-{TARGET}.rlib"));
    if let Some(rlib) = &extra.runtime {
        compile.arg("--extern").arg(format!("recomp_rt={}", rlib.display()));
    }
    let source = match &extra.registers {
        Some(registers) => {
            let wrapped = dir.join("unit.rs");
            let text = std::fs::read_to_string(source)?;
            std::fs::write(&wrapped, format!("{text}\n#[path = {registers:?}]\nmod registers;\n"))?;
            wrapped
        }
        None => source.to_path_buf(),
    };
    tool(compile.args(["--crate-type", "lib", "--emit=obj", "--crate-name", "x", "-o"]).arg(&object_file).arg(&source))?;
    let bytes = std::fs::read(&object_file)?;
    let object = object::File::parse(&*bytes)?;
    let mut stubs = HashMap::new();
    let mut symbols = Vec::new();
    for symbol in object.symbols().filter(|s| s.is_undefined()) {
        let name = symbol.name()?;
        // mangled names come from core, which the link provides
        if name.is_empty() || name.starts_with("_R") || name.starts_with("_ZN") {
            continue;
        }
        let address = match image.routines.get(name) {
            Some(&(address, _)) => address,
            None => {
                let address = STUBS + 8 * stubs.len() as u32;
                stubs.insert(address, name.to_string());
                address
            }
        };
        symbols.push(format!("--defsym={name}={address:#x}"));
    }
    let sysroot = String::from_utf8(Command::new("rustc").args(["--print", "sysroot"]).output()?.stdout)?;
    let linker = format!("{}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld", sysroot.trim());
    let libraries = std::fs::read_dir(format!("/opt/sysroot/lib/rustlib/{TARGET}/lib"))?.map(|e| Ok(e?.path())).collect::<Result<Vec<_>>>()?;
    tool(Command::new(linker)
        .args(["-flavor", "gnu", "--gc-sections", "--unresolved-symbols=ignore-all", "-e", &unit.name])
        .arg(format!("-Ttext={TEXT:#x}"))
        .args(symbols)
        .arg("-o")
        .arg(&elf_file)
        .arg(&object_file)
        .args(&extra.runtime)
        .args(libraries))?;
    let bytes = std::fs::read(&elf_file)?;
    let elf = object::File::parse(&*bytes)?;
    let mut segments = Vec::new();
    let mut text = 0..0;
    for section in elf.sections() {
        let address = section.address() as u32;
        let name = section.name()?;
        if name == ".text" {
            text = address..address + section.size() as u32;
        }
        let allocated = matches!(section.flags(), object::SectionFlags::Elf { sh_flags } if sh_flags & u64::from(object::elf::SHF_ALLOC) != 0);
        if allocated && section.size() > 0 {
            let mut data = section.data()?.to_vec();
            data.resize(section.size() as usize, 0);
            segments.push((address, data));
        }
    }
    Ok(Rewrite { segments, entry: elf.entry() as u32, text, stubs })
}

fn case(unit: &Unit, n: u64) -> Case {
    let seed = mix(0x5347_4921, n);
    let mut args = Vec::new();
    for (i, (&mask, &pointer)) in unit.signature.params.iter().zip(&unit.pointers).enumerate() {
        let r = mix(seed, 0x3000 + i as u64);
        if mask == u64::MAX {
            args.resize(args.len() + args.len() % 2, 0);
            args.extend([plausible(r), plausible(r >> 7)]);
        } else if pointer {
            args.push(0x8010_0000 + 0x1_0000 * i as u32);
        } else {
            args.push(plausible(r) & mask as u32);
        }
    }
    Case { args, seed, recorded: None }
}

pub fn check(source: &Path, address: u32, image: &Image, extra: &Extra, cases: u64, dir: &Path) -> Result<Verdict> {
    let unit = unit::parse(&std::fs::read_to_string(source)?)?;
    let Some(name) = image.names.get(&address) else { return Ok(Verdict::Unchecked("not in the code map".into())) };
    let size = image.routines[name].1;
    if !image.segments.iter().any(|(base, b)| *base <= address && address - base < b.len() as u32) {
        return Ok(Verdict::Unchecked("its bytes are not loaded".into()));
    }
    if unit.externs.keys().any(|n| PRIVILEGED.contains(&n.as_str())) {
        return Ok(Verdict::Unchecked("privileged instructions".into()));
    }
    if !unit.statics.is_empty() {
        return Ok(Verdict::Unchecked("globals declared by name".into()));
    }
    let rewrite = match build(source, &unit, image, extra, dir) {
        Ok(r) => r,
        Err(e) => return Ok(Verdict::Unchecked(format!("does not build: {e}"))),
    };
    let mut callees = image.names.clone();
    callees.extend(rewrite.stubs.clone());
    let original = Side {
        segments: &image.segments,
        entry: address,
        body: address..address + size,
        callees: &image.names,
        signatures: &unit.externs,
    };
    let translated = Side {
        segments: &[image.segments.clone(), rewrite.segments].concat(),
        entry: rewrite.entry,
        body: rewrite.text,
        callees: &callees,
        signatures: &unit.externs,
    };
    let real = image.recorded.get(&address).map_or(&[][..], Vec::as_slice).iter().enumerate().map(|(n, r)| Case {
        args: r.args.to_vec(),
        seed: mix(0x5347_4921, n as u64),
        recorded: Some(r.clone()),
    });
    let (mut compared, mut replayed, mut faults) = (0, 0, 0);
    for case in real.chain((0..cases).map(|n| case(&unit, n))) {
        let a = execute(&original, &case)?;
        if !matches!(a.end, End::Returned(..)) {
            faults += matches!(a.end, End::Fault(_)) as u64;
            continue;
        }
        let b = execute(&translated, &case)?;
        if let Some(cause) = difference(&a, &b, unit.signature.result) {
            let replayed = if case.recorded.is_some() { "recorded" } else { "random" };
            return Ok(Verdict::Differs(cause.into(), format!("{replayed}: {}", detail(&a, &b, cause))));
        }
        compared += 1;
        replayed += u64::from(case.recorded.is_some());
    }
    Ok(match compared {
        0 if faults >= cases => Verdict::Unchecked("the original faults on every input".into()),
        0 => Verdict::Unchecked("the original never returns within the instruction limit".into()),
        _ if replayed > 0 => Verdict::PassRecorded,
        _ => Verdict::Pass,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u32 = 0x8100_0000;

    /// The original: `helper(x + 1) + 2`, with `helper` at 0x81001000.
    const ORIGINAL: [u32; 7] = [0x27bd_ffe8, 0xafbf_0010, 0x0c40_0400, 0x2484_0001, 0x8fbf_0010, 0x2442_0002, 0x03e0_0008];

    fn verdict(body: &str, tag: &str) -> Verdict {
        verdict_with(body, tag, &Extra::default())
    }

    fn verdict_with(body: &str, tag: &str, extra: &Extra) -> Verdict {
        let mut code: Vec<u32> = ORIGINAL.to_vec();
        code.push(0x27bd_0018); // addiu sp,24 in the delay slot
        verdict_on(&code, &[], body, tag, extra)
    }

    /// `data` follows the routine in the image.
    fn verdict_on(code: &[u32], data: &[u8], body: &str, tag: &str, extra: &Extra) -> Verdict {
        let dir = std::env::temp_dir().join(format!("sgi-check-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("r.rs");
        std::fs::write(&source, format!("extern \"C\" {{ fn helper(a0: i32) -> i32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) -> i32 {{ {body} }}\n")).unwrap();
        let image = Image {
            segments: vec![(AT, code.iter().flat_map(|w| w.to_be_bytes()).chain(data.iter().copied()).collect())],
            routines: HashMap::from([("caller".into(), (AT, 4 * code.len() as u32)), ("helper".into(), (0x8100_1000, 8))]),
            names: HashMap::from([(AT, "caller".into()), (0x8100_1000, "helper".into())]),
            recorded: HashMap::new(),
        };
        let v = check(&source, AT, &image, extra, 8, &dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        v
    }

    #[test]
    fn a_faithful_rewrite_passes() {
        assert_eq!(verdict("helper(x.wrapping_add(1)).wrapping_add(2)", "pass"), Verdict::Pass);
    }

    #[test]
    fn a_rewritten_unit_can_use_the_runtime_crate_and_the_register_file() {
        let dir = std::env::temp_dir().join(format!("sgi-check-extra-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rt.rs"), "pub fn two() -> i32 { 2 }\n").unwrap();
        std::fs::write(dir.join("regs.rs"), "pub const ONE: i32 = 1;\n").unwrap();
        let extra = Extra::build(Some(&dir.join("rt.rs")), Some(&dir.join("regs.rs")), &dir).unwrap();
        let body = "helper(x.wrapping_add(crate::registers::ONE)).wrapping_add(recomp_rt::two())";
        assert_eq!(verdict_with(body, "runtime", &extra), Verdict::Pass);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_string_literal_matches_the_same_string_in_the_image() {
        // helper("hi\n"), the string just past the routine
        let code = [0x27bd_ffe8, 0xafbf_0010, 0x3c04_8100, 0x0c40_0400, 0x2484_0020, 0x8fbf_0010, 0x03e0_0008, 0x27bd_0018];
        let body = |s: &str| format!("helper(b\"{s}\\n\\0\".as_ptr() as i32)");
        assert_eq!(verdict_on(&code, b"hi\n\0", &body("hi"), "text", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_on(&code, b"hi\n\0", &body("ho"), "other-text", &Extra::default()), Verdict::Differs(c, _) if c == "call arguments"));
    }

    #[test]
    fn a_wrong_result_and_a_wrong_argument_are_caught() {
        assert!(matches!(verdict("helper(x.wrapping_add(1)).wrapping_add(3)", "result"), Verdict::Differs(c, _) if c == "return value"));
        assert!(matches!(verdict("helper(x).wrapping_add(2)", "argument"), Verdict::Differs(c, _) if c == "call arguments"));
        assert!(matches!(verdict("x", "call"), Verdict::Differs(c, _) if c == "return value"));
    }
}
