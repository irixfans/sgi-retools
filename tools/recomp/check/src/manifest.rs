//! The bytes a PROM manifest (`*.prom.json` from promkit) says the machine loads, and where.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Deserialize)]
struct Manifest {
    segments: Vec<Segment>,
}

#[derive(Deserialize)]
struct Segment {
    file: String,
    load: Option<String>,
    #[serde(default)]
    regions: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    address: String,
    /// Null for a zero-filled region, which has no bytes in the file.
    offset: Option<String>,
    length: String,
}

pub fn hex(text: &str) -> Result<u64> {
    let digits = text.strip_prefix("0x").with_context(|| format!("not a hex number: {text}"))?;
    u64::from_str_radix(digits, 16).with_context(|| format!("not a hex number: {text}"))
}

/// A segment's regions need not be contiguous in its file, so each is placed on its own.
pub fn load(manifest: &Path) -> Result<Vec<(u64, Vec<u8>)>> {
    let text = std::fs::read_to_string(manifest).with_context(|| format!("cannot read {}", manifest.display()))?;
    let parsed: Manifest = serde_json::from_str(&text).with_context(|| format!("{}", manifest.display()))?;
    let dir = manifest.parent().unwrap_or(Path::new("."));
    let mut out = Vec::new();
    for segment in parsed.segments {
        // a flat image has no address of its own; its regions carry them
        if segment.load.is_none() && segment.regions.is_empty() {
            continue;
        }
        let path = dir.join(&segment.file);
        let bytes = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        if let (Some(load), true) = (&segment.load, segment.regions.is_empty()) {
            out.push((hex(load)?, bytes));
            continue;
        }
        for region in &segment.regions {
            let Some(offset) = &region.offset else { continue };
            let start = hex(offset)? as usize;
            let part = bytes.get(start..start + hex(&region.length)? as usize);
            let part = part.with_context(|| format!("{}: a region runs past the end", segment.file))?;
            out.push((hex(&region.address)?, part.to_vec()));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_are_placed_from_their_own_file_offsets_and_flat_segments_whole() {
        let dir = std::env::temp_dir().join(format!("sgi-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("fw.bin"), b"CCCC..DD").unwrap();
        std::fs::write(dir.join("flat.bin"), b"FF").unwrap();
        std::fs::write(dir.join("p.prom.json"), r#"{"segments":[
            {"file":"fw.bin","load":"0x81000000","regions":[
                {"address":"0x81000000","offset":"0x0","length":"0x4"},
                {"address":"0x81000004","offset":"0x6","length":"0x2"},
                {"address":"0x81000006","offset":null,"length":"0x100"}]},
            {"file":"flat.bin","load":"0xbfc00000"},
            {"file":"absent.bin","load":null},
            {"file":"flat.bin","load":null,"regions":[{"address":"0x1000","offset":"0x0","length":"0x2"}]}]}"#).unwrap();
        let got = load(&dir.join("p.prom.json")).unwrap();
        assert_eq!(got, [(0x8100_0000, b"CCCC".to_vec()), (0x8100_0004, b"DD".to_vec()), (0xbfc0_0000, b"FF".to_vec()), (0x1000, b"FF".to_vec())]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
