//! One image's pipeline settings (`tools/recomp/images/*.toml`).

use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    /// `o32` or `n64`.
    pub abi: String,
    /// The checker's processor model, which run-image.sh passes on; R10000 when absent.
    #[allow(dead_code)]
    pub cpu: Option<String>,
    /// File name of the PROM image.
    pub image: String,
    /// Path of its chips files, without `.code.json` or `.types.h`.
    pub code_map: String,
    /// Whether the code is linked in KSEG0 while chips lists it in KSEG1, where the machine starts it.
    #[serde(default)]
    pub cached: bool,
    /// Address ranges (start, exclusive end) where every access must survive decompiling.
    #[serde(default)]
    pub volatile: Vec<[String; 2]>,
    #[serde(default)]
    pub preserve_load_order: bool,
}

pub fn load(path: &Path) -> Result<Image> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("{}", path.display()))
}
