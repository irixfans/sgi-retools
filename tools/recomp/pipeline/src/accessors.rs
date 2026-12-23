//! Routines that only move values through FP registers. A decompiler drops the writes as dead, so they are
//! translated from the instructions.

use std::path::Path;

use anyhow::{Context as _, Result};

use crate::asm::Image;

/// The parameters and body of an n64 routine that is straight-line register moves, or None.
fn translate(words: &[u32]) -> Option<(usize, bool, Vec<String>)> {
    let end = words.iter().position(|&w| w == 0x03e0_0008)?;
    // the delay slot runs before the return
    let straight = words[..end].iter().chain(words.get(end + 1));
    let mut written = [false; 32];
    let (mut params, mut moved, mut body) = (0, false, Vec::new());
    for &w in straight {
        let (op, rs, rt, rd) = (w >> 26, (w >> 21 & 31) as usize, (w >> 16 & 31) as usize, (w >> 11 & 31) as usize);
        let (shift, funct, immediate) = (w >> 6 & 31, w & 63, w & 0xffff);
        let mut read = |r: usize| match r {
            0 => Some("0u64".to_owned()),
            _ if written[r] => Some(format!("r{r}")),
            4..=11 => {
                params = params.max(r - 3);
                Some(format!("arg{}", r - 4))
            }
            _ => None,
        };
        let signed = immediate as u16 as i16;
        let (to, value) = match (op, rs, funct) {
            _ if w == 0 => continue,
            (17, 0, _) => (rt, format!("recomp_rt::mfc1::<{rd}>() as i32 as u64")),
            (17, 1, _) => (rt, format!("recomp_rt::dmfc1::<{rd}>()")),
            (17, 4, _) => {
                body.push(format!("recomp_rt::mtc1::<{rd}>({} as u32);", read(rt)?));
                moved = true;
                continue;
            }
            (17, 5, _) => {
                body.push(format!("recomp_rt::dmtc1::<{rd}>({});", read(rt)?));
                moved = true;
                continue;
            }
            (15, ..) => (rt, format!("{:#x}u64", ((immediate << 16) as i32) as i64 as u64)),
            (13, ..) => (rt, format!("{} | {immediate:#x}", read(rs)?)),
            (12, ..) => (rt, format!("{} & {immediate:#x}", read(rs)?)),
            (9, ..) => (rt, format!("({} as i32).wrapping_add({signed}) as u64", read(rs)?)),
            (25, ..) => (rt, format!("{}.wrapping_add({signed}i64 as u64)", read(rs)?)),
            (0, _, 0x24) => (rd, format!("{} & {}", read(rs)?, read(rt)?)),
            (0, _, 0x25) => (rd, format!("{} | {}", read(rs)?, read(rt)?)),
            (0, _, 0x00) => (rd, format!("(({} as u32) << {shift}) as i32 as u64", read(rt)?)),
            (0, _, 0x02) => (rd, format!("(({} as u32) >> {shift}) as i32 as u64", read(rt)?)),
            (0, _, 0x38) => (rd, format!("{} << {shift}", read(rt)?)),
            (0, _, 0x3a) => (rd, format!("{} >> {shift}", read(rt)?)),
            (0, _, 0x3c) => (rd, format!("{} << {}", read(rt)?, shift + 32)),
            (0, _, 0x3e) => (rd, format!("{} >> {}", read(rt)?, shift + 32)),
            _ => return None,
        };
        moved |= op == 17;
        if to != 0 {
            body.push(format!("let r{to}: u64 = {value};"));
            written[to] = true;
        }
    }
    moved.then_some((params, written[2], body))
}

/// The unit with its routine's body replaced, keeping the name the rewrite gave it.
fn replace(unit: &str, words: &[u32]) -> Option<String> {
    let (params, returns, mut body) = translate(words)?;
    let at = unit.find("#[no_mangle]").or_else(|| unit.find("#[export_name"))?;
    let name = unit[at..].split_once(" fn ")?.1.split_once('(')?.0;
    let params: Vec<String> = (0..params).map(|n| format!("arg{n}: u64")).collect();
    if returns {
        body.push("r2".to_owned());
    }
    let result = if returns { " -> u64" } else { "" };
    let attribute = unit[at..].lines().next()?;
    Some(format!("{}{attribute}\npub unsafe extern \"C\" fn {name}({}){result} {{\n    {}\n}}\n", &unit[..at], params.join(", "), body.join("\n    ")))
}

/// Rewrites the units in `out` of every routine that is only register moves, and says how many there were.
pub fn run(image: &Image, routines: &[(u64, u64)], out: &Path) -> Result<usize> {
    let mut replaced = 0;
    for &(address, size) in routines {
        let path = out.join(format!("r_{address:x}.rs"));
        if !path.exists() {
            continue;
        }
        let words: Vec<u32> = (0..size / 4).filter_map(|i| image.word(address + 4 * i)).collect();
        let unit = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        if let Some(unit) = replace(&unit, &words) {
            std::fs::write(&path, unit)?;
            replaced += 1;
        }
    }
    Ok(replaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routine_of_register_moves_is_translated_from_its_instructions() {
        let unit = "#![allow(dead_code)]\n#[no_mangle]\npub unsafe extern \"C\" fn get_bit() -> i64 {\n    0\n}\n";
        // dmfc1 v0,$f0; dsrl v0,v0,16; jr ra; andi v0,v0,1
        let got = replace(unit, &[0x4422_0000, 0x0002_143a, 0x03e0_0008, 0x3042_0001]).unwrap();
        assert_eq!(got, "#![allow(dead_code)]\n#[no_mangle]\npub unsafe extern \"C\" fn get_bit() -> u64 {\n    let r2: u64 = recomp_rt::dmfc1::<0>();\n    let r2: u64 = r2 >> 16;\n    let r2: u64 = r2 & 0x1;\n    r2\n}\n");
        // dmtc1 a1,$f5; jr ra
        let got = replace(unit, &[0x44a5_2800, 0x03e0_0008, 0]).unwrap();
        assert!(got.contains("fn get_bit(arg0: u64, arg1: u64) {\n    recomp_rt::dmtc1::<5>(arg1);"), "{got}");
        // a branch, or no move at all, is left to the decompiler
        assert!(replace(unit, &[0x4422_0000, 0x1080_0003, 0x03e0_0008, 0]).is_none());
        assert!(replace(unit, &[0x2402_0001, 0x03e0_0008, 0]).is_none());
    }
}
