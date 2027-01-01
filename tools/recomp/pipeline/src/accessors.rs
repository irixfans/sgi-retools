//! Routines that only move values through FP and system-coprocessor registers. A decompiler drops FP writes as
//! dead and reads a system register after the write that follows it, so they are translated from the instructions.

use std::path::Path;

use anyhow::{Context as _, Result};

use crate::asm::Image;
use crate::facts::Routine;

/// The parameters and body of a routine that is straight-line register moves, or None.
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
            // mfc0 and mtc0 of a register's first selection
            (16, 0, 0) if shift == 0 => (rt, format!("recomp_rt::mfc0::<{rd}>() as i32 as u64")),
            (16, 4, 0) if shift == 0 => {
                body.push(format!("recomp_rt::mtc0::<{rd}>({} as u32);", read(rt)?));
                moved = true;
                continue;
            }
            (17, 0, _) => (rt, format!("recomp_rt::mfc1::<{rd}>() as i32 as u64")),
            (17, 1, _) => (rt, format!("recomp_rt::dmfc1::<{rd}>()")),
            (17, 2, _) => (rt, format!("recomp_rt::cfc1::<{rd}>() as i32 as u64")),
            (17, 4, _) => {
                body.push(format!("recomp_rt::mtc1::<{rd}>({} as u32);", read(rt)?));
                moved = true;
                continue;
            }
            (17, 6, _) => {
                body.push(format!("recomp_rt::ctc1::<{rd}>({} as u32);", read(rt)?));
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
        moved |= matches!(op, 16 | 17);
        if to != 0 {
            body.push(format!("let r{to}: u64 = {value};"));
            written[to] = true;
        }
    }
    moved.then_some((params, written[2], body))
}

/// The C prototype the instructions support, so callers and the routine agree on what is passed.
pub fn prototype(words: &[u32], name: &str) -> Option<String> {
    if clear_fprs(words).is_some() {
        return Some(format!("void {name}(void)"));
    }
    // only the 64-bit FP accessors lack prototypes of their own
    words.iter().take_while(|&&w| w != 0x03e0_0008).any(|w| w >> 26 == 17).then_some(())?;
    let (params, returns, _) = translate(words)?;
    let params: Vec<String> = (0..params).map(|n| format!("unsigned long long a{n}")).collect();
    let params = if params.is_empty() { "void".to_owned() } else { params.join(", ") };
    Some(format!("{} {name}({params})", if returns { "unsigned long long" } else { "void" }))
}

/// The unit with its routine's body replaced. The signature stays, because callers declare it.
fn replace(unit: &str, words: &[u32]) -> Option<String> {
    let (params, returns, body) = translate(words)?;
    let at = unit.find("#[no_mangle]").or_else(|| unit.find("#[export_name"))?;
    let open = at + unit[at..].find('{')?;
    let signature = &unit[at..open];
    let (_, rest) = signature.split_once(" fn ")?.1.split_once('(')?;
    let (inside, result) = rest.rsplit_once(')')?;
    let declared: Vec<(&str, &str)> = inside.split(',').filter_map(|p| p.split_once(':')).map(|(n, t)| (n.trim().trim_start_matches("mut "), t.trim())).collect();
    let result = result.trim().strip_prefix("->").map(str::trim);
    // a routine that reads more than it is handed, or must return what it never sets, stays as it is
    if declared.len() < params || (result.is_some() && !returns) {
        return None;
    }
    let mut lines: Vec<String> = (0..params).map(|n| format!("let arg{n}: u64 = {} as u64;", declared[n].0)).collect();
    // the registers' names may shadow the declared ones, so those are read first
    lines.extend(body);
    if let Some(ty) = result {
        lines.push(format!("r2 as {ty}"));
    }
    Some(format!("{}{{\n    {}\n}}\n", &unit[..open], lines.join("\n    ")))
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

fn delay_entry(name: &str, word: u32, next: &str) -> Option<String> {
    if word & 0xffe0_07ff != 0x4080_0000 {
        return None;
    }
    let (_, next) = next.split_once("#[no_mangle]")?.1.split_once("pub unsafe extern \"C\" fn ")?;
    let (callee, signature) = next.split_once('(')?;
    let (formal, result) = signature.split_once(')')?;
    let (result, _) = result.split_once('{')?;
    let mut names = Vec::new();
    let mut params = Vec::new();
    for param in formal.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, ty) = param.split_once(':')?;
        let name = name.trim_start_matches("mut ").trim();
        names.push(name);
        params.push(format!("{name}: {}", ty.trim()));
    }
    let source = match (word >> 16) & 31 {
        0 => "0",
        reg @ 4..=11 => *names.get((reg - 4) as usize)?,
        _ => return None,
    };
    let args = names.join(", ");
    let params = params.join(", ");
    let register = (word >> 11) & 31;
    Some(format!(
        "extern \"C\" {{\n    fn {callee}({params}){result};\n}}\n\n#[no_mangle]\n\
         pub unsafe extern \"C\" fn {name}({params}){result}{{\n    \
             recomp_rt::mtc0::<{register}>({source} as u32);\n    {callee}({args})\n}}\n"
    ))
}

/// A call into a return's delay slot executes that instruction and falls through to the next routine.
pub fn write_delay_entries(image: &Image, entries: &[Routine], out: &Path) -> Result<usize> {
    let mut written = 0;
    for entry in entries {
        if image.word(entry.address - 4) != Some(0x03e0_0008) {
            continue;
        }
        let next = out.join(format!("r_{:x}.rs", entry.address + 4));
        if !next.with_extension("rs.typed").is_file() {
            continue;
        }
        let next = std::fs::read_to_string(next)?;
        let Some(unit) = image.word(entry.address).and_then(|word| delay_entry(&entry.name, word, &next)) else { continue };
        let path = out.join(format!("r_{:x}.rs", entry.address));
        std::fs::write(&path, unit)?;
        std::fs::write(path.with_extension("rs.typed"), "")?;
        written += 1;
    }
    Ok(written)
}

fn frame_stores(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [.., 0x03e0_0008, _] = words else { return None };
    let mut saved_live_register = false;
    let body = words.iter().map(|&word| {
        let (op, base, reg, cp0) = (word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31);
        let offset = word as i16;
        Some(match (op, base) {
            _ if word == 0 => "nop".to_owned(),
            _ if word == 0x03e0_0008 => "jr $31".to_owned(),
            _ if word == 0x0000_1025 => "or $2,$0,$0".to_owned(),
            (63, 4) => {
                saved_live_register |= reg >= 16;
                format!("sd ${reg},{offset}($4)")
            }
            (61, 4) => {
                saved_live_register = true;
                format!("sdc1 $f{reg},{offset}($4)")
            }
            (16, 0 | 1) if reg == 1 && word & 0x7ff == 0 => {
                let op = if base == 0 { "mfc0" } else { "dmfc0" };
                format!("{op} $1,${cp0}")
            }
            _ => return None,
        })
    }).collect::<Option<Vec<_>>>()?;
    saved_live_register.then_some((body, words.contains(&0x0000_1025)))
}

fn read_entry_register(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [.., 0x03e0_0008, _] = words else { return None };
    let mut reads = 0;
    let instructions = words.iter().enumerate().map(|(index, word)| {
        let op = match word {
            0 => return Some("nop".to_owned()),
            0x03e0_0008 if index == words.len() - 2 => return Some("jr $31".to_owned()),
            0x03a0_1025 => "or $2,$29,$0",
            0x03e0_1025 => "or $2,$31,$0",
            0x4442_0000 => "cfc1 $2,$0",
            _ => return None,
        };
        reads += 1;
        Some(op.to_owned())
    }).collect::<Option<Vec<_>>>()?;
    (reads == 1).then_some((instructions, true))
}

fn update_entry_result(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let &[update, 0x03e0_0008, effect] = words else { return None };
    let (update, effect) = if update >> 16 == 0x3442 && effect & 0xffff_07ff == 0x44a2_0000 {
        (format!("ori $2,$2,{}", update as u16), format!("dmtc1 $2,$f{}", effect >> 11 & 31))
    } else if update & 0xffff_f83f == 0x0002_103e && effect >> 26 == 63 {
        let (base, value) = (effect >> 21 & 31, effect >> 16 & 31);
        if !(4..=11).contains(&base) || !(4..=11).contains(&value) {
            return None;
        }
        (format!("dsrl32 $2,$2,{}", update >> 6 & 31), format!("sd ${value},{}(${base})", effect as i16))
    } else {
        return None;
    };
    Some((vec![update, "jr $31".to_owned(), effect], true))
}

fn tlb_sequence(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [.., 0x03e0_0008, _] = words else { return None };
    let mut used_tlb = false;
    let mut result = false;
    let body = words.iter().enumerate().map(|(index, &word)| {
        let (op, rs, rt, rd) = (word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31);
        let (shift, func) = (word >> 6 & 31, word & 63);
        let immediate = word as u16;
        let (op, dest, operands) = match word {
            0 => return Some("nop".to_owned()),
            0x03e0_0008 if index == words.len() - 2 => return Some("jr $31".to_owned()),
            0x4200_0001 | 0x4200_0002 | 0x4200_0008 => {
                used_tlb = true;
                return Some(match func { 1 => "tlbr", 2 => "tlbwi", _ => "tlbp" }.to_owned());
            }
            _ => match (op, rs, shift, func) {
                (16, 0, 0, 0) => ("mfc0", rt, format!("${rt},${rd}")),
                (16, 1, 0, 0) => ("dmfc0", rt, format!("${rt},${rd}")),
                (16, 4, 0, 0) => ("mtc0", 0, format!("${rt},${rd}")),
                (16, 5, 0, 0) => ("dmtc0", 0, format!("${rt},${rd}")),
                (0, 0, _, 0) => ("sll", rd, format!("${rd},${rt},{shift}")),
                (0, 0, _, 0x38) => ("dsll", rd, format!("${rd},${rt},{shift}")),
                (0, 0, _, 0x3c) => ("dsll32", rd, format!("${rd},${rt},{shift}")),
                (0, _, 0, 0x24) => ("and", rd, format!("${rd},${rs},${rt}")),
                (0, _, 0, 0x25) => ("or", rd, format!("${rd},${rs},${rt}")),
                (9, _, _, _) => ("addiu", rt, format!("${rt},${rs},{}", immediate as i16)),
                (12, _, _, _) => ("andi", rt, format!("${rt},${rs},{immediate}")),
                (13, _, _, _) => ("ori", rt, format!("${rt},${rs},{immediate}")),
                (14, _, _, _) => ("xori", rt, format!("${rt},${rs},{immediate}")),
                (35, 29, _, _) => ("lw", rt, format!("${rt},{}($29)", immediate as i16)),
                _ => return None,
            },
        };
        if !matches!(dest, 0..=15 | 24 | 25) {
            return None;
        }
        result |= dest == 2;
        Some(format!("{op} {operands}"))
    }).collect::<Option<Vec<_>>>()?;
    used_tlb.then_some((body, result))
}

fn frame_restore(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [0x00a0_1025, loads @ .., 0x1440_0002, delay, 0x2402_0001, 0x03e0_0008, 0] = words else { return None };
    let mut restored = 0u32;
    let mut load = |word: u32| {
        if word & 0xffe0_0000 != 0xdc80_0000 { return None; }
        let register = word >> 16 & 31;
        let bit = 1 << register;
        if restored & bit != 0 { return None; }
        restored |= bit;
        Some(format!("ld ${register},{}($4)", word as i16))
    };
    let mut body = vec!["or $2,$5,$0".to_owned()];
    for &word in loads {
        body.push(load(word)?);
    }
    body.extend(["bne $2,$0,2f".to_owned(), load(*delay)?]);
    // The restored continuation uses the saved registers and treats a zero result as one.
    if restored != 0xe0ff_0000 { return None; }
    body.extend(["addiu $2,$0,1", "2:", "jr $31", "nop"].map(str::to_owned));
    Some((body, true))
}

pub(crate) fn naked_accessor(unit: &str, body: &[String], returns_value: bool) -> Option<String> {
    let start = unit.find("#[no_mangle]").or_else(|| unit.find("#[export_name"))?;
    let open = start + unit[start..].find('{')?;
    let head = &unit[..open];
    let (signature, parameters) = unit[start..open].split_once('(')?;
    let (parameters, result) = parameters.rsplit_once(')')?;
    if parameters.contains('(') || (!result.trim().is_empty() && !returns_value) {
        return None;
    }
    let parameters = parameters.split(',').map(|p| p.trim().trim_start_matches("mut ")).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(", ");
    let feature = if head.contains("#![feature(asm_experimental_arch)]") { "" } else { "#![feature(asm_experimental_arch)]\n" };
    let instructions = body.iter().map(|op| format!("{op:?},")).collect::<Vec<_>>().join("\n        ");
    Some(format!("{feature}{}#[unsafe(naked)]\n{signature}({parameters}){result}{{\n    core::arch::naked_asm!(\n        \
        \".set push\", \".set noreorder\", \".set noat\", \".set hardfloat\",\n        {instructions}\n        \".set pop\",\n    );\n}}\n",
        &head[..start]))
}

fn restore_after_sync(words: &[u32]) -> Option<u32> {
    let [.., 0x1580_0003, 0, 0x0000_000f, restore, 0x03e0_0008, 0] = words else { return None };
    (restore & 0xffff_07ff == 0x44a4_0000).then_some(restore >> 11 & 31)
}

fn save_incoming_gprs_to_fprs(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [moves @ .., 0x03e0_0008, 0] = words else { return None };
    if moves.is_empty() {
        return None;
    }
    let mut body: Vec<_> = moves.iter().map(|&word| {
        if word & 0xffe0_07ff != 0x44a0_0000 {
            return None;
        }
        Some(format!("dmtc1 ${},$f{}", word >> 16 & 31, word >> 11 & 31))
    }).collect::<Option<_>>()?;
    body.extend(["jr $31".to_owned(), "nop".to_owned()]);
    Some((body, false))
}

fn enter_fp_snapshot(words: &[u32], target: &str) -> Option<(Vec<String>, bool)> {
    let [0x401a_6000, 0x3c1b_2400, 0x035b_d025, 0x409a_6000] = words else { return None };
    // The snapshot also reads the caller's registers outside the C ABI.
    let mut body = ["mfc0 $26,$12", "lui $27,0x2400", "or $26,$26,$27", "mtc0 $26,$12"].map(str::to_owned).to_vec();
    body.extend([format!("j {target}"), "nop".to_owned()]);
    Some((body, false))
}

fn clear_fprs(words: &[u32]) -> Option<(Vec<String>, bool)> {
    let [save, moves @ .., jump, 0] = words else { return None };
    let through = save >> 11 & 31;
    if save & 0xffff_07ff != 0x03e0_0025 || !(16..=23).contains(&through) || *jump != (through << 21 | 8) || moves.is_empty() {
        return None;
    }
    let mut body = vec![format!("or ${through},$31,$0")];
    for &word in moves {
        if word & 0xffff_07ff != 0x44a0_0000 {
            return None;
        }
        body.push(format!("dmtc1 $0,$f{}", word >> 11 & 31));
    }
    body.extend([format!("jr ${through}"), "nop".to_owned()]);
    Some((body, false))
}

fn switch_stack_for_call(words: &[u32], name: &str) -> Option<String> {
    let [0x0080_6025, 0xfcdf_0000, 0x64c6_fff8, 0x00a0_2025, 0xfcdd_0000, 0x0180_f809,
        0x00c0_e825, 0xdfbf_0008, 0xdfbd_0000, 0x03e0_0008, 0] = words else { return None };
    let body = [
        "or $12,$4,$0", "sd $31,0($6)", "daddiu $6,$6,-8", "or $4,$5,$0", "sd $29,0($6)",
        "jalr $12", "or $29,$6,$0", "ld $31,8($29)", "ld $29,0($29)", "jr $31", "nop",
    ].map(str::to_owned);
    let unit = format!("#[no_mangle]\npub unsafe extern \"C\" fn {name}(target: *mut u8, argument: u64, stack: *mut u64) {{}}");
    naked_accessor(&unit, &body, false)
}

fn read_performance_counter(words: &[u32], name: &str) -> Option<String> {
    let [0x1480_0004, 0, 0x4002_c801, 0x03e0_0008, 0, cases @ .., 0x0000_1025, 0x03e0_0008, 0] = words else { return None };
    if cases.len() != 18 || !cases.chunks_exact(6).zip(1..=3).all(|(case, index)| {
        case == [0x2401_0000 | index, 0x1481_0004, 0, 0x4002_c801 | index << 1, 0x03e0_0008, 0]
    }) {
        return None;
    }
    let mut body = Vec::new();
    for index in 0..4 {
        if index == 0 {
            body.push("bne $4,$0,2f".to_owned());
        } else {
            body.extend([format!("addiu $1,$0,{index}"), "bne $4,$1,2f".to_owned()]);
        }
        let read = format!(".word {:#010x}", 0x4002_c801 | index << 1);
        body.extend(["nop".to_owned(), read, "jr $31".to_owned(), "nop".to_owned(), "2:".to_owned()]);
    }
    body.extend(["or $2,$0,$0", "jr $31", "nop"].map(str::to_owned));
    let unit = format!("#[no_mangle]\npub unsafe extern \"C\" fn {name}(index: i64) -> i64 {{}}");
    naked_accessor(&unit, &body, true)
}

fn set_fault<'a>(words: &[u32], address: u64, name: &str, save_name: impl FnOnce(u64) -> Option<&'a str>) -> Option<String> {
    let [0x3c0c_c000, 0x658c_0000, 0x000c_6438, high, 0x000c_6438, low, 0x8d8c_0000, 0x1580_0008,
        0x2402_0000, 0x10a0_0003, 0, 0x442c_0800, 0xfcac_0000, 0x44a4_0800, branch, 0, 0x03e0_0008, 0] = words else { return None };
    if high >> 16 != 0x658c || low >> 16 != 0x658c || branch >> 16 != 0x1480 {
        return None;
    }
    let target = (address + 0x3c).wrapping_add_signed(4 * i64::from(*branch as i16));
    let save = save_name(target)?;
    let mut body = ["lui $12,0xc000", "daddiu $12,$12,0", "dsll $12,$12,16"].map(str::to_owned).to_vec();
    body.extend([
        format!("daddiu $12,$12,{}", *high as i16),
        "dsll $12,$12,16".to_owned(),
        format!("daddiu $12,$12,{}", *low as i16),
    ]);
    body.extend([
        "lw $12,0($12)", "bne $12,$0,3f", "addiu $2,$0,0",
        "beq $5,$0,2f", "nop", "dmfc1 $12,$f1", "sd $12,0($5)",
        "2:", "dmtc1 $4,$f1", "beq $4,$0,3f", "nop",
    ].map(str::to_owned));
    body.extend([format!("j {save}"), "nop".to_owned(), "3:".to_owned(), "jr $31".to_owned(), "nop".to_owned()]);
    let unit = format!("#[no_mangle]\npub unsafe extern \"C\" fn {name}(new: i64, previous: *mut core::ffi::c_void) -> i64 {{}}");
    naked_accessor(&unit, &body, true)
}

fn keep_sync_restore(unit: &str, register: u32) -> Option<String> {
    let (_, signature) = unit.split_once("pub unsafe extern \"C\" fn ")?;
    let (_, formals) = signature.split_once('(')?;
    let formal = formals.trim_start().trim_start_matches("mut ");
    if !formal.starts_with("arg0:") || unit.contains("recomp_rt::dmtc1") { return None; }
    let barrier = "recomp_rt::sync();";
    let (before, after) = unit.split_once(barrier)?;
    if after.contains(barrier) { return None; }
    let indent = before.rsplit('\n').next().unwrap_or_default();
    if !indent.trim().is_empty() { return None; }
    Some(format!("{before}{barrier}\n{indent}recomp_rt::dmtc1::<{register}>(arg0 as u64);{after}"))
}

/// Preserve entry registers and TLB operations that the decompiler models as expressions.
pub fn write_context_accessors(image: &Image, routines: &[Routine], raw: &Path, out: &Path) -> Result<usize> {
    let mut written = 0;
    for (index, routine) in routines.iter().enumerate() {
        let (address, size) = (routine.address, routine.size);
        let words = (0..size / 4).map(|i| image.word(address + 4 * i)).collect::<Option<Vec<_>>>();
        let Some(words) = words.as_deref() else { continue };
        let snapshot = || {
            let next = routines.get(index + 1).filter(|next| next.address == address + size)?;
            let entry = enter_fp_snapshot(words, &next.name)?;
            let next_words = (0..next.size / 4).map(|i| image.word(next.address + 4 * i)).collect::<Option<Vec<_>>>()?;
            save_incoming_gprs_to_fprs(&next_words)?;
            Some(entry)
        };
        let body = frame_stores(words).or_else(|| read_entry_register(words)).or_else(|| update_entry_result(words))
            .or_else(|| tlb_sequence(words)).or_else(|| frame_restore(words))
            .or_else(|| save_incoming_gprs_to_fprs(words)).or_else(snapshot).or_else(|| clear_fprs(words));
        let restore = restore_after_sync(words);
        let save_name = |target: u64| {
            let index = routines.binary_search_by_key(&target, |r| r.address).ok()?;
            out.join(format!("r_{target:x}.rs.typed")).is_file().then_some(routines[index].name.as_str())
        };
        let native = switch_stack_for_call(words, &routine.name).or_else(|| read_performance_counter(words, &routine.name))
            .or_else(|| set_fault(words, address, &routine.name, save_name));
        if body.is_none() && restore.is_none() && native.is_none() { continue; }
        let file = format!("r_{address:x}.rs");
        let path = out.join(&file);
        let replacement = if native.is_some() {
            native
        } else {
            let typed = path.is_file() && path.with_extension("rs.typed").is_file();
            let source = if path.is_file() { path.clone() } else { raw.join(file) };
            if !source.is_file() {
                continue;
            }
            let unit = std::fs::read_to_string(source)?;
            match body {
                Some((instructions, returns_value)) => naked_accessor(&unit, &instructions, returns_value),
                None if typed => restore.and_then(|register| keep_sync_restore(&unit, register)),
                None => None,
            }
        };
        if let Some(unit) = replacement {
            std::fs::write(&path, unit)?;
            std::fs::write(path.with_extension("rs.typed"), "")?;
            written += 1;
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_fault_keeps_the_previous_context_and_tail_calls_the_save() {
        let words = [0x3c0c_c000, 0x658c_0000, 0x000c_6438, 0x658c_1300, 0x000c_6438, 0x658c_1000, 0x8d8c_0000, 0x1580_0008,
            0x2402_0000, 0x10a0_0003, 0, 0x442c_0800, 0xfcac_0000, 0x44a4_0800, 0x1480_ffd4, 0, 0x03e0_0008, 0];
        let unit = set_fault(&words, 0x2000, "fault", |target| (target == 0x1f8c).then_some("save")).unwrap();
        assert!(unit.contains("\"dmfc1 $12,$f1\",\n        \"sd $12,0($5)\","));
        assert!(unit.contains("\"dmtc1 $4,$f1\",\n        \"beq $4,$0,3f\",\n        \"nop\",\n        \"j save\","));
        assert!(set_fault(&words, 0x2000, "fault", |_| None).is_none());
    }

    #[test]
    fn the_performance_counter_reader_keeps_each_selector() {
        let mut words = vec![0x1480_0004, 0, 0x4002_c801, 0x03e0_0008, 0];
        for index in 1..=3 {
            words.extend([0x2401_0000 | index, 0x1481_0004, 0, 0x4002_c801 | index << 1, 0x03e0_0008, 0]);
        }
        words.extend([0x0000_1025, 0x03e0_0008, 0]);
        let unit = read_performance_counter(&words, "counter").unwrap();
        for selected in [0x4002_c801, 0x4002_c803, 0x4002_c805, 0x4002_c807] {
            assert!(unit.contains(&format!(".word {selected:#010x}")));
        }
        words[2] = 0x4002_c800;
        assert!(read_performance_counter(&words, "counter").is_none());
    }

    #[test]
    fn a_call_on_another_stack_keeps_the_switch_in_the_delay_slot() {
        let mut words = [0x0080_6025, 0xfcdf_0000, 0x64c6_fff8, 0x00a0_2025, 0xfcdd_0000, 0x0180_f809,
            0x00c0_e825, 0xdfbf_0008, 0xdfbd_0000, 0x03e0_0008, 0];
        let unit = switch_stack_for_call(&words, "on_stack").unwrap();
        assert!(unit.contains("\"jalr $12\",\n        \"or $29,$6,$0\",\n        \"ld $31,8($29)\",\n        \"ld $29,0($29)\","));
        words[6] = 0;
        assert!(switch_stack_for_call(&words, "on_stack").is_none());
    }

    #[test]
    fn an_fpr_clear_through_a_saved_return_has_no_c_result() {
        let words = [0x03e0_8025, 0x44a0_0000, 0x44a0_0800, 0x0200_0008, 0];
        assert_eq!(prototype(&words, "clear").as_deref(), Some("void clear(void)"));
        let (body, result) = clear_fprs(&words).unwrap();
        assert_eq!(body, ["or $16,$31,$0", "dmtc1 $0,$f0", "dmtc1 $0,$f1", "jr $16", "nop"]);
        assert!(!result);
        assert!(clear_fprs(&[0x03e0_8025, 0x44a0_0000, 0x0220_0008, 0]).is_none());
    }

    #[test]
    fn fp_snapshot_keeps_registers_outside_the_c_abi() {
        let words = [0x44a1_3000, 0x44b0_a000, 0x03e0_0008, 0];
        let (body, returns) = save_incoming_gprs_to_fprs(&words).unwrap();
        assert_eq!(body, ["dmtc1 $1,$f6", "dmtc1 $16,$f20", "jr $31", "nop"]);
        assert!(!returns);
        assert!(save_incoming_gprs_to_fprs(&[0x44a1_3000, 0x1000_0000, 0x03e0_0008, 0]).is_none());
        let words = [0x401a_6000, 0x3c1b_2400, 0x035b_d025, 0x409a_6000];
        let (body, _) = enter_fp_snapshot(&words, "snapshot").unwrap();
        assert_eq!(body, ["mfc0 $26,$12", "lui $27,0x2400", "or $26,$26,$27", "mtc0 $26,$12", "j snapshot", "nop"]);
    }

    #[test]
    fn a_register_read_keeps_its_position_relative_to_the_return() {
        let (sp, returns) = read_entry_register(&[0x03e0_0008, 0x03a0_1025]).unwrap();
        assert!(returns);
        assert_eq!(sp, ["jr $31", "or $2,$29,$0"]);
        let (fir, _) = read_entry_register(&[0x4442_0000, 0, 0x03e0_0008, 0]).unwrap();
        assert_eq!(fir, ["cfc1 $2,$0", "nop", "jr $31", "nop"]);
        assert!(read_entry_register(&[0x03a0_1025, 0x4442_0000, 0x03e0_0008, 0]).is_none());
        assert!(read_entry_register(&[0x03e0_0008, 0x03e0_0008, 0x03a0_1025]).is_none());
    }

    #[test]
    fn a_conditional_fp_restore_stays_after_the_barrier() {
        let words = [0x1580_0003, 0, 0xf, 0x44a4_1000, 0x03e0_0008, 0];
        let src = "pub unsafe extern \"C\" fn restore(arg0: i64) {\n    if ready() {\n        recomp_rt::sync();\n    }\n}";
        let unit = keep_sync_restore(src, restore_after_sync(&words).unwrap()).unwrap();
        assert!(unit.contains("recomp_rt::sync();\n        recomp_rt::dmtc1::<2>(arg0 as u64);\n    }"));
        assert!(keep_sync_restore(&unit, 2).is_none());
    }

    #[test]
    fn a_tlb_sequence_keeps_the_original_register_moves() {
        let words = [0x402d_5000, 0x40a4_5000, 0x4200_0008, 0x4002_0000, 0x03e0_0008, 0x40ad_5000];
        let (body, returns) = tlb_sequence(&words).unwrap();
        assert!(returns);
        assert_eq!(body, ["dmfc0 $13,$10", "dmtc0 $4,$10", "tlbp", "mfc0 $2,$0", "jr $31", "dmtc0 $13,$10"]);
        assert!(tlb_sequence(&[0x1000_0001, 0x4200_0008, 0x03e0_0008, 0]).is_none());
    }

    #[test]
    fn the_incoming_result_register_is_updated_before_the_delay_slot() {
        let (body, returns) = update_entry_result(&[0x3442_0004, 0x03e0_0008, 0x44a2_3800]).unwrap();
        assert!(returns);
        assert_eq!(body, ["ori $2,$2,4", "jr $31", "dmtc1 $2,$f7"]);
        let (body, _) = update_entry_result(&[0x0002_107e, 0x03e0_0008, 0xfc85_0008]).unwrap();
        assert_eq!(body, ["dsrl32 $2,$2,1", "jr $31", "sd $5,8($4)"]);
        assert!(update_entry_result(&[0x0002_107e, 0x03e0_0008, 0xffa5_0008]).is_none());
    }

    #[test]
    fn a_frame_save_uses_the_incoming_registers_and_keeps_its_delay_slot() {
        // sd sp,0(a0); mfc0 at,Status; sd at,8(a0); jr ra; sdc1 f7,16(a0)
        let code = [0xfc9d_0000, 0x4001_6000, 0xfc81_0008, 0x03e0_0008, 0xf487_0010];
        let (body, zero_result) = frame_stores(&code).unwrap();
        assert_eq!(body, ["sd $29,0($4)", "mfc0 $1,$12", "sd $1,8($4)", "jr $31", "sdc1 $f7,16($4)"]);
        let unit = naked_accessor("#[no_mangle]\npub unsafe extern \"C\" fn save(mut p: *mut u64) {}", &body, zero_result).unwrap();
        assert!(unit.contains("#[unsafe(naked)]\n#[no_mangle]"));
        assert!(unit.contains("fn save(p: *mut u64)"));
        assert!(frame_stores(&[0xfc9d_0000, 0x1000_0000, 0x03e0_0008, 0]).is_none());
    }

    #[test]
    fn a_frame_save_returns_zero_when_it_sets_the_result_register() {
        // sd sp,0(a0); move v0,zero; jr ra; nop
        let (body, zero_result) = frame_stores(&[0xfc9d_0000, 0x0000_1025, 0x03e0_0008, 0]).unwrap();
        let signature = "#[no_mangle]\npub unsafe extern \"C\" fn save(p: *mut u64) -> i64 { 0 }";
        let unit = naked_accessor(signature, &body, zero_result).unwrap();
        assert!(unit.contains("fn save(p: *mut u64) -> i64"));
        assert!(unit.contains("or $2,$0,$0"));
        assert!(naked_accessor(signature, &body, false).is_none());
    }

    #[test]
    fn a_called_delay_slot_moves_its_argument_before_entering_the_next_routine() {
        let next = "#[no_mangle]\npub unsafe extern \"C\" fn tail(mut arg0: *mut u8, arg1: u64) -> u64 { 0 }\n";
        let unit = delay_entry("entry", 0x4085_e000, next).unwrap();
        assert!(unit.contains("fn entry(arg0: *mut u8, arg1: u64) -> u64"), "{unit}");
        assert!(unit.contains("recomp_rt::mtc0::<28>(arg1 as u32);\n    tail(arg0, arg1)"), "{unit}");
        assert!(delay_entry("entry", 0x4005_e000, next).is_none());
    }

    #[test]
    fn an_old_status_register_is_read_before_the_new_one_is_written() {
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn set_SR(arg0: i32) -> u32 {\n    0\n}\n";
        // mfc0 v0,$12; nop; mtc0 a0,$12; jr ra; nop
        let words = [0x4002_6000, 0, 0x4084_6000, 0x03e0_0008, 0];
        let got = replace(unit, &words).unwrap();
        assert!(got.ends_with("let r2: u64 = recomp_rt::mfc0::<12>() as i32 as u64;\n    recomp_rt::mtc0::<12>(arg0 as u32);\n    r2 as u32\n}\n"), "{got}");
        assert!(prototype(&words, "set_SR").is_none());
    }

    #[test]
    fn fpu_control_registers_are_read_and_written() {
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn swap_fcsr(arg0: i64) -> i64 {\n    0\n}\n";
        // cfc1 v0,$31; ctc1 a0,$31; jr ra; nop
        let words = [0x4442_f800, 0x44c4_f800, 0x03e0_0008, 0];
        let got = replace(unit, &words).unwrap();
        assert!(got.contains("let r2: u64 = recomp_rt::cfc1::<31>() as i32 as u64;\n    recomp_rt::ctc1::<31>(arg0 as u32);\n"), "{got}");
        assert_eq!(prototype(&words, "swap_fcsr").unwrap(), "unsigned long long swap_fcsr(unsigned long long a0)");
    }

    #[test]
    fn a_routine_of_register_moves_is_translated_from_its_instructions() {
        let unit = |signature: &str| format!("#![allow(dead_code)]\n#[no_mangle]\npub unsafe extern \"C\" fn get_bit({signature} {{\n    0\n}}\n");
        // dmfc1 v0,$f0; dsrl v0,v0,16; jr ra; andi v0,v0,1
        let bit = [0x4422_0000, 0x0002_143a, 0x03e0_0008, 0x3042_0001];
        let got = replace(&unit(") -> i64"), &bit).unwrap();
        assert!(got.ends_with("-> i64 {\n    let r2: u64 = recomp_rt::dmfc1::<0>();\n    let r2: u64 = r2 >> 16;\n    let r2: u64 = r2 & 0x1;\n    r2 as i64\n}\n"), "{got}");
        // dmtc1 a1,$f5; jr ra: the declared signature stays, whatever its types
        let store = [0x44a5_2800, 0x03e0_0008, 0];
        let got = replace(&unit("mut arg0: *mut u8, arg1: i16)"), &store).unwrap();
        assert!(got.contains("(mut arg0: *mut u8, arg1: i16) {\n    let arg0: u64 = arg0 as u64;\n    let arg1: u64 = arg1 as u64;\n    recomp_rt::dmtc1::<5>(arg1);"), "{got}");
        assert!(replace(&unit(")"), &store).is_none());
        assert_eq!(prototype(&store, "set_bsr").unwrap(), "void set_bsr(unsigned long long a0, unsigned long long a1)");
        assert_eq!(prototype(&bit, "get_bit").unwrap(), "unsigned long long get_bit(void)");
        // a branch, or no move at all, is left to the decompiler
        assert!(replace(&unit(")"), &[0x4422_0000, 0x1080_0003, 0x03e0_0008, 0]).is_none());
        assert!(prototype(&[0x2402_0001, 0x03e0_0008, 0], "f").is_none());
    }
}
