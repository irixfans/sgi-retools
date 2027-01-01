//! Stack-switching entries with a callable continuation and a shared restore tail.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;

use crate::accessors::naked_accessor;
use crate::asm::{self, Image};
use crate::facts::{Facts, Routine};

fn words(image: &Image, address: u64, size: u64) -> Option<Vec<u32>> {
    if size % 4 != 0 { return None; }
    (0..size / 4).map(|n| image.word(address + 4 * n)).collect()
}

fn saves_frame(entry: &[u32], tail: &[u32]) -> bool {
    let Some(&copy) = entry.first() else { return false };
    let [.., load_ra, load_sp, 0x03e0_0008, 0] = tail else { return false };
    let saved_sp = copy >> 11 & 31;
    copy & 0xffff_07ff == 0x03a0_0025 && *load_ra >> 16 == 0xdfbf && *load_sp >> 16 == 0xdfbd
        && entry.contains(&(0xffbf_0000 | load_ra & 0xffff))
        && entry.contains(&(0xffa0_0000 | saved_sp << 16 | load_sp & 0xffff))
}

fn callback_address(entry: &[u32], target: u64, symbol: &str) -> Option<BTreeMap<usize, String>> {
    for (i, &lui) in entry.iter().enumerate() {
        let reg = lui >> 16 & 31;
        if lui >> 26 != 15 || !(4..=11).contains(&reg) { continue; }
        let mut writes = (i + 1..entry.len()).filter(|&j| asm::written(entry[j]) == Some(reg));
        let positions: Vec<_> = writes.by_ref().take(5).collect();
        let [higher, shift_hi, hi, shift_lo, lo] = positions[..] else { continue };
        let add = 0x6400_0000 | reg << 21 | reg << 16;
        let shift = reg << 16 | reg << 11 | 16 << 6 | 0x38;
        if entry[shift_hi] != shift || entry[shift_lo] != shift || entry[lo - 1] >> 26 != 3
            || [higher, hi, lo].iter().any(|&j| entry[j] & 0xffff_0000 != add) {
            continue;
        }
        let value = [higher, hi, lo].iter().enumerate().fold(i64::from(lui as i16) << 16, |val, (part, &j)| {
            let val = if part == 0 { val } else { val << 16 };
            val.wrapping_add(i64::from(entry[j] as i16))
        });
        if value as u64 != target || (i + 1..lo - 1).any(|j| !positions.contains(&j)
            && (asm::has_delay_slot(entry[j]) || asm::read(entry[j]) & (1 << reg) != 0)) {
            continue;
        }
        return Some(BTreeMap::from([
            (i, format!("lui ${reg},%highest({symbol})")),
            (higher, format!("daddiu ${reg},${reg},%higher({symbol})")),
            (hi, format!("daddiu ${reg},${reg},%hi({symbol})")),
            (lo, format!("daddiu ${reg},${reg},%lo({symbol})")),
        ]));
    }
    None
}

fn spell_body(body: &[u32], start: u64, shared_tail: Option<u64>, replacements: &BTreeMap<usize, String>,
              routines: &[Routine], calls: &mut BTreeSet<usize>) -> Option<Vec<String>> {
    body.iter().enumerate().map(|(i, &w)| {
        let pc = start + 4 * i as u64;
        if let Some(spelling) = replacements.get(&i) { return Some(spelling.clone()); }
        if w >> 26 == 3 {
            let target = asm::jump_target(w, pc);
            let callee = routines.binary_search_by_key(&target, |r| r.address).ok()?;
            calls.insert(callee);
            return Some(format!("jal {}", routines[callee].name));
        }
        if asm::has_delay_slot(w) && w != 0x03e0_0008 {
            let (target, unconditional) = asm::branch(w, pc)?;
            if unconditional && i + 2 == body.len() && shared_tail == Some(target) {
                return Some("b 2f".into());
            }
            let end = start + 4 * body.len() as u64;
            if !(start..end).contains(&target) && !(target == end && shared_tail == Some(target)) { return None; }
        }
        Some(format!(".word {w:#010x}"))
    }).collect()
}

fn formals(entry: &Routine, raw: &Path) -> Option<String> {
    let text = std::fs::read_to_string(raw.join(format!("{:#x}.c", entry.address))).ok()?;
    let header = crate::translate::header(&text)?;
    let (_, args) = header.strip_prefix("void ")?.split_once('(')?;
    args.strip_suffix(')')?.split(',').enumerate().map(|(index, param)| {
        let ty = match param.trim().split([' ', '*']).next()? {
            "void" if param.contains('*') => "*mut core::ffi::c_void",
            "long" => "i64",
            "ulong" | "ulonglong" | "undefined8" => "u64",
            _ => return None,
        };
        Some(format!("a{index}: {ty}"))
    }).collect::<Option<Vec<_>>>().map(|args| args.join(", "))
}

fn externs(calls: BTreeSet<usize>, routines: &[Routine], out: &Path) -> Option<String> {
    calls.into_iter().map(|index| {
        let callee = &routines[index];
        let unit = std::fs::read_to_string(out.join(format!("r_{:x}.rs", callee.address))).ok()?;
        let (_, head) = unit.split_once("pub unsafe extern \"C\" fn ")?;
        let (head, _) = head.split_once('{')?;
        let (name, args) = head.split_once('(')?;
        let (args, result) = args.rsplit_once(')')?;
        if name != callee.name || args.contains('(') { return None; }
        let args = args.split(',').map(|p| p.trim().trim_start_matches("mut ")).filter(|p| !p.is_empty()).collect::<Vec<_>>();
        Some(format!("    fn {name}({}){};\n", args.join(", "), result.trim_end()))
    }).collect::<Option<String>>().map(|decls| format!("extern \"C\" {{\n{decls}}}\n"))
}

fn entries(image: &Image, facts: &Facts, entry: &Routine, next: &Routine, raw: &Path, out: &Path) -> Option<(String, String)> {
    let tail_start = next.address.checked_add(next.size)?;
    if entry.address.checked_add(entry.size)? != next.address { return None; }
    let tail_size = *facts.tails.get(&tail_start)?;
    let entry_words = words(image, entry.address, entry.size)?;
    let [.., b, 0] = entry_words.as_slice() else { return None };
    if asm::branch(*b, next.address - 8) != Some((tail_start, true))
        || entry_words[..entry_words.len() - 2].iter().any(|&w| asm::has_delay_slot(w) && w >> 26 != 3) {
        return None;
    }
    let tail = words(image, tail_start, tail_size)?;
    if !saves_frame(&entry_words, &tail) { return None; }
    let replacements = callback_address(&entry_words, next.address, &next.name)?;
    let continuation = words(image, next.address, next.size)?;
    let mut shared_calls = BTreeSet::new();
    let tail = spell_body(&tail, tail_start, None, &BTreeMap::new(), &facts.routines, &mut shared_calls)?;
    let make = |routine: &Routine, code: &[u32], args: &str, replacements: &BTreeMap<usize, String>| {
        let mut calls = shared_calls.clone();
        let mut body = spell_body(code, routine.address, Some(tail_start), replacements, &facts.routines, &mut calls)?;
        body.push("2:".to_owned());
        body.extend(tail.iter().cloned());
        let decls = externs(calls, &facts.routines, out)?;
        let unit = format!("{decls}#[no_mangle]\npub unsafe extern \"C\" fn {}({args}) {{}}", routine.name);
        naked_accessor(&unit, &body, false)
    };
    let args = formals(entry, raw)?;
    Some((make(entry, &entry_words, &args, &replacements)?, make(next, &continuation, "", &BTreeMap::new())?))
}

pub fn write(image: &Image, facts: &Facts, raw: &Path, out: &Path) -> Result<usize> {
    let mut written = 0;
    for pair in facts.routines.windows(2) {
        let [entry, next] = pair else { continue };
        let Some((start, continuation)) = entries(image, facts, entry, next, raw, out) else { continue };
        for (routine, unit) in [(entry, start), (next, continuation)] {
            let path = out.join(format!("r_{:x}.rs", routine.address));
            std::fs::write(&path, unit)?;
            std::fs::write(path.with_extension("rs.typed"), [])?;
            written += 1;
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_callback_address_is_relocated_through_the_call_delay_slot() {
        // Build a3 = 0x12345678 across an unrelated load, with the low part in jal's delay slot.
        let code = [0x3c07_0000, 0x64e7_0000, 0xdfa4_0010, 0x0007_3c38, 0x64e7_1234, 0x0007_3c38, 0x0c00_0800, 0x64e7_5678];
        let relocations = callback_address(&code, 0x1234_5678, "resume").unwrap();
        assert_eq!(relocations[&0], "lui $7,%highest(resume)");
        assert_eq!(relocations[&7], "daddiu $7,$7,%lo(resume)");
        assert!(!relocations.contains_key(&2));
        assert!(callback_address(&code, 0x1234_567c, "resume").is_none());

        let mut observes_partial = code;
        observes_partial[2] = 0x00e0_2025;
        assert!(callback_address(&observes_partial, 0x1234_5678, "resume").is_none());
    }

    #[test]
    fn a_continuation_keeps_its_conditional_branch_to_the_adjacent_tail() {
        let code = [0x1080_0001, 0];
        let mut calls = BTreeSet::new();
        let body = spell_body(&code, 0x1000, Some(0x1008), &BTreeMap::new(), &[], &mut calls).unwrap();
        assert_eq!(body, [".word 0x10800001", ".word 0x00000000"]);
        assert!(spell_body(&code, 0x1000, Some(0x1010), &BTreeMap::new(), &[], &mut calls).is_none());
    }
}
