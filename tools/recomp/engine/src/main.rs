//! sgi-engine: rewrite translated units as a rules file directs.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use sgi_engine::{Rules, rewrite};

const USAGE: &str = "usage: sgi-engine --rules FILE [--rules FILE ...] --out DIR UNIT.rs...
  UNIT is r_<address>.rs; the output keeps its name. DIR/report.json lists what is left in each.";

#[derive(serde::Serialize)]
struct Row {
    error: Option<String>,
    left: Vec<String>,
}

fn main() -> Result<()> {
    let (mut rules, mut out, mut units) = (Vec::new(), None, Vec::new());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules" => rules.push(PathBuf::from(args.next().context(USAGE)?)),
            "--out" => out = Some(PathBuf::from(args.next().context(USAGE)?)),
            _ => units.push(PathBuf::from(arg)),
        }
    }
    let out = out.context(USAGE)?;
    let rules = Rules::load(&rules)?;
    std::fs::create_dir_all(&out)?;
    let mut report = BTreeMap::new();
    for unit in &units {
        let name = unit.file_name().context(USAGE)?.to_string_lossy().into_owned();
        let address = name.strip_prefix("r_").and_then(|n| n.strip_suffix(".rs")).and_then(|n| u64::from_str_radix(n, 16).ok());
        let address = address.with_context(|| format!("{name} is not r_<address>.rs"))?;
        let text = std::fs::read_to_string(unit).with_context(|| format!("cannot read {}", unit.display()))?;
        // one routine the engine cannot take must not stop the rest
        let row = match std::panic::catch_unwind(|| rewrite(&text, &rules, address)) {
            Ok(Ok(output)) => {
                std::fs::write(out.join(&name), output.text)?;
                Row { error: None, left: output.left }
            }
            Ok(Err(e)) => Row { error: Some(format!("{e:#}")), left: Vec::new() },
            Err(_) => Row { error: Some("the engine panicked".into()), left: Vec::new() },
        };
        report.insert(name, row);
    }
    std::fs::write(out.join("report.json"), serde_json::to_string_pretty(&report)?)?;
    let failed = report.values().filter(|r| r.error.is_some()).count();
    let clean = report.values().filter(|r| r.error.is_none() && r.left.is_empty()).count();
    println!("{} rewritten, {clean} with nothing left, {failed} failed", report.len() - failed);
    Ok(())
}
