use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use sgi_rulesgen::{Inputs, Project, generate};

const USAGE: &str = "usage: sgi-rulesgen --chips DIR@REV --registers DIR@REV [--registers ...] --platform ipNN \
--image-config FILE --project FILE --out DIR";

#[derive(serde::Deserialize)]
struct Image {
    abi: String,
    code_map: String,
}

/// A repository at a revision, so a run reads committed facts only.
struct Source {
    dir: String,
    rev: String,
}

impl Source {
    fn parse(arg: &str) -> Result<Source> {
        let (dir, rev) = arg.rsplit_once('@').with_context(|| format!("{arg}: want DIR@REV"))?;
        Ok(Source { dir: dir.into(), rev: rev.into() })
    }

    fn git(&self, args: &[&str]) -> Result<String> {
        let out = Command::new("git").arg("-C").arg(&self.dir).args(args).output().context("git")?;
        if !out.status.success() {
            bail!("{}: {}", self.dir, String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8(out.stdout)?)
    }

    fn show(&self, path: &str) -> Result<String> {
        self.git(&["show", &format!("{}:{path}", self.rev)])
    }

    /// The register descriptions under generated/json.
    fn units(&self) -> Result<Vec<String>> {
        let names = self.git(&["ls-tree", "-r", "--name-only", &self.rev, "generated/json/"])?;
        names.lines().filter(|n| n.ends_with(".json")).map(|n| self.show(n)).collect()
    }
}

fn main() -> Result<()> {
    let mut chips = None;
    let mut sources = Vec::new();
    let (mut platform, mut image, mut project, mut out) = (None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().context(USAGE)?;
        match flag.as_str() {
            "--chips" => chips = Some(Source::parse(&value)?),
            "--registers" => sources.push(Source::parse(&value)?),
            "--platform" => platform = Some(value),
            "--image-config" => image = Some(value),
            "--project" => project = Some(value),
            "--out" => out = Some(value),
            _ => bail!("{USAGE}"),
        }
    }
    let (chips, platform, out) = (chips.context(USAGE)?, platform.context(USAGE)?, out.context(USAGE)?);
    let read = |path: Option<String>| -> Result<String> {
        let path = path.context(USAGE)?;
        std::fs::read_to_string(&path).with_context(|| format!("cannot read {path}"))
    };
    let image: Image = toml::from_str(&read(image)?).context("image config")?;
    let project: Project = toml::from_str(&read(project)?).context("project file")?;

    let mut units = chips.units()?;
    for source in &sources {
        units.extend(source.units()?);
    }
    let address_map = chips.show("devices/address-map.toml")?;
    let code_map = chips.show(&format!("{}.code.json", image.code_map))?;
    let output = generate(&Inputs { abi: &image.abi, platform: &platform, address_map: &address_map, units: &units, code_map: &code_map, project: &project })?;

    let out = Path::new(&out);
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("rules.toml"), output.rules)?;
    std::fs::write(out.join("registers.rs"), output.registers)?;
    for reason in &output.skipped {
        eprintln!("skipped: {reason}");
    }
    println!("wrote {}/rules.toml and registers.rs, {} skipped", out.display(), output.skipped.len());
    Ok(())
}
