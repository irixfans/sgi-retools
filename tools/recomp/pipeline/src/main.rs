//! The generic stages of the PROM decompile-to-Rust pipeline (docs/designs/prom-recomp-pipeline.md).

mod accessors;
mod config;
mod asm;
mod bootstrap;
mod counts;
mod facts;
mod ghidra;
mod second;
mod translate;
mod unit;

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

const USAGE: &str = "usage: sgi-recomp ghidra|second-look|translate|accessors --image-config FILE (--chips DIR | --facts DIR) --work DIR [--retools DIR] [--cpus N]
  --facts is the --out directory of `promkit build`; --chips reads chips at the pin
  ghidra also wants --images DIR, the directory holding the PROM images
  accessors wants --out DIR, the rewritten units, and the output of ghidra in --work
  second-look wants --m2c DIR, an m2c checkout, and the output of ghidra in --work";

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().context(USAGE)?;
    let mut options = HashMap::new();
    while let Some(flag) = args.next() {
        let value = args.next().with_context(|| format!("{flag} wants a value\n{USAGE}"))?;
        options.insert(flag, value);
    }
    let path = |name: &str| options.get(name).map(PathBuf::from).with_context(|| format!("{name} is required\n{USAGE}"));
    if !["ghidra", "second-look", "translate", "accessors"].contains(&command.as_str()) {
        bail!("{USAGE}");
    }
    let retools = options.get("--retools").map_or_else(|| PathBuf::from("."), PathBuf::from).canonicalize()?;
    let image = config::load(&path("--image-config")?)?;
    let facts = if options.contains_key("--facts") {
        facts::load_built(&path("--facts")?, &image.code_map, &image)?
    } else {
        let pin = std::fs::read_to_string(retools.join("tools/recomp/chips.pin")).context("no tools/recomp/chips.pin; give --retools")?;
        facts::load(&path("--chips")?, pin.trim(), &image.code_map, &image)?
    };
    let work = path("--work")?;
    std::fs::create_dir_all(&work)?;
    let in_git = std::process::Command::new("git").arg("-C").arg(&work).args(["rev-parse", "--is-inside-work-tree"]).output()?;
    if in_git.status.success() {
        bail!("--work {} is inside a git work tree; its output holds SGI code", work.display());
    }
    let work = work.canonicalize()?;
    let cpus = options.get("--cpus").map(|c| c.parse()).transpose()?.unwrap_or(8);
    if command == "translate" {
        let volatile = image.volatile.iter().map(|[a, b]| Ok((facts::parse_hex(a)?, facts::parse_hex(b)?))).collect::<Result<Vec<_>>>()?;
        let code = second::load_image(&work.join("unpack"), &image.image)?.0;
        let routines: Vec<(u64, u64)> = facts.routines.iter().map(|r| (r.address, r.size)).collect();
        let rules = facts::symbol_rules(&facts.data, &facts.routines)? + &asm::unaligned_rules(&code, &routines);
        std::fs::write(work.join("symbols.toml"), rules)?;
        return translate::run(&image, &volatile, facts.types.as_deref(), &work, cpus);
    }
    if command == "accessors" {
        let code = second::load_image(&work.join("unpack"), &image.image)?.0;
        let routines: Vec<(u64, u64)> = facts.routines.iter().map(|r| (r.address, r.size)).collect();
        let out = path("--out")?;
        let replaced = accessors::run(&code, &routines, &out)?;
        println!("{replaced} register-move routines translated from their instructions");
        let slots = accessors::write_delay_entries(&code, &facts.delay_entries, &out)?;
        if slots != 0 {
            println!("{slots} callable delay slots translated from their instructions");
        }
        if image.abi == "n64" {
            let contexts = accessors::write_context_accessors(&code, &facts.routines, &work.join("rust"), &out)?;
            if contexts != 0 {
                println!("{contexts} context routines translated from their instructions");
            }
            let entries = bootstrap::write(&code, &facts, &work.join("ghidra/c"), &out)?;
            if entries != 0 {
                println!("{entries} stack-switching entries translated from their instructions");
            }
        }
        return Ok(());
    }
    if command == "second-look" {
        let options = second::Options { retools, m2c: path("--m2c")?.canonicalize()?, work, cpus };
        return second::run(&image, &facts, &options);
    }
    ghidra::run(&image, &facts, &ghidra::Paths { retools, images: path("--images")?, work }, cpus)
}
