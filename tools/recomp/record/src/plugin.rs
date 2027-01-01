//! The part of QEMU's plugin API (qemu-plugin.h, version 7) the recorder uses.

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::record::Recorder;

const READ_REGISTERS: c_int = 1;
const READS_AND_WRITES: c_int = 3;

#[repr(C)]
struct GArray {
    data: *const Descriptor,
    len: c_uint,
}

#[repr(C)]
struct GByteArray {
    data: *const u8,
    len: c_uint,
}

#[repr(C)]
struct Descriptor {
    handle: *const c_void,
    name: *const c_char,
    feature: *const c_char,
    read_only: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
union Data {
    u8: u8,
    u16: u16,
    u32: u32,
    u64: u64,
    u128: [u64; 2],
}

#[repr(C)]
struct MemValue {
    kind: c_int,
    data: Data,
}

type VcpuCallback = extern "C" fn(c_uint, *mut c_void);
type MemCallback = extern "C" fn(c_uint, u32, u64, *mut c_void);

unsafe extern "C" {
    fn qemu_plugin_register_vcpu_init_cb(id: u64, cb: VcpuCallback, data: *mut c_void);
    fn qemu_plugin_register_vcpu_tb_trans_cb(id: u64, cb: extern "C" fn(*mut c_void, *mut c_void), data: *mut c_void);
    fn qemu_plugin_register_atexit_cb(id: u64, cb: extern "C" fn(*mut c_void), data: *mut c_void);
    fn qemu_plugin_register_vcpu_insn_exec_cb(insn: *mut c_void, cb: VcpuCallback, flags: c_int, data: *mut c_void);
    fn qemu_plugin_register_vcpu_mem_cb(insn: *mut c_void, cb: MemCallback, flags: c_int, rw: c_int, data: *mut c_void);
    fn qemu_plugin_tb_n_insns(tb: *const c_void) -> usize;
    fn qemu_plugin_tb_get_insn(tb: *const c_void, index: usize) -> *mut c_void;
    fn qemu_plugin_insn_vaddr(insn: *const c_void) -> u64;
    fn qemu_plugin_insn_data(insn: *const c_void, dest: *mut c_void, len: usize) -> usize;
    fn qemu_plugin_mem_size_shift(info: u32) -> c_uint;
    fn qemu_plugin_mem_is_store(info: u32) -> bool;
    fn qemu_plugin_mem_get_value(info: u32) -> MemValue;
    fn qemu_plugin_get_registers() -> *mut GArray;
    fn qemu_plugin_read_register(handle: *const c_void, buffer: *mut GByteArray) -> bool;
    fn g_array_free(array: *mut GArray, free_segment: c_int) -> *mut c_char;
    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_set_size(array: *mut GByteArray, len: c_uint) -> *mut GByteArray;
    fn g_byte_array_free(array: *mut GByteArray, free_segment: c_int) -> *mut u8;
}

#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static qemu_plugin_version: c_int = 7;

/// One instruction of a watched routine.
struct Watched {
    routine: u64,
    size: u64,
    pc: u64,
    word: u32,
}

struct State {
    /// By address; leaked once so callbacks can point at them.
    instructions: HashMap<u64, &'static Watched>,
    /// The routines are 64-bit ones, with eight argument registers.
    wide: bool,
    /// Handles of the general registers, by number.
    registers: HashMap<u32, usize>,
    /// The memory callback cannot request register access.
    stack_pointers: HashMap<c_uint, u64>,
    recorder: Recorder,
    out: File,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

fn state() -> MutexGuard<'static, State> {
    STATE.get().expect("installed").lock().unwrap_or_else(|e| e.into_inner())
}

impl State {
    fn register(&self, number: u32) -> u64 {
        let Some(&handle) = self.registers.get(&number) else { return 0 };
        unsafe {
            let buffer = g_byte_array_new();
            g_byte_array_set_size(buffer, 0);
            let mut value = 0;
            let width = if self.wide { 8 } else { 4 };
            if qemu_plugin_read_register(handle as *const c_void, buffer) && (*buffer).len as usize >= width {
                let bytes = std::slice::from_raw_parts((*buffer).data, (*buffer).len as usize);
                value = bytes[bytes.len() - width..].iter().fold(0, |v, &b| v << 8 | u64::from(b));
            }
            g_byte_array_free(buffer, 1);
            value
        }
    }

    fn write(&mut self, all: bool) {
        for call in self.recorder.take(all) {
            let mut line = serde_json::to_vec(&call).expect("a call serialises");
            line.push(b'\n');
            if let Err(e) = self.out.write_all(&line) {
                eprintln!("sgi-record: cannot write: {e}");
            }
        }
    }
}

extern "C" fn initialised(_: c_uint, _: *mut c_void) {
    let mut s = state();
    unsafe {
        let list = qemu_plugin_get_registers();
        for i in 0..(*list).len as usize {
            let d = &*(*list).data.add(i);
            let name = CStr::from_ptr(d.name).to_string_lossy();
            if let Some(number) = name.strip_prefix('r').and_then(|n| n.parse().ok()) {
                s.registers.insert(number, d.handle as usize);
            }
        }
        g_array_free(list, 1);
    }
    if s.registers.len() < 32 {
        eprintln!("sgi-record: QEMU describes {} of the 32 registers; nothing useful will be recorded", s.registers.len());
    }
}

extern "C" fn execute(cpu: c_uint, data: *mut c_void) {
    let watched = unsafe { &*data.cast::<Watched>() };
    let mut s = state();
    let sp = s.register(29);
    s.stack_pointers.insert(cpu, sp);
    if watched.pc == watched.routine {
        let last = if s.wide { 11 } else { 7 };
        let args: Vec<u64> = (4..=last).map(|n| s.register(n)).collect();
        let ra = s.register(31);
        s.recorder.enter(watched.routine, watched.size, &args, sp, ra);
        s.write(false);
    }
    let s = &mut *s;
    let mut recorder = std::mem::take(&mut s.recorder);
    recorder.step(watched.routine, watched.pc, watched.word, || (s.register(2), s.register(3)));
    s.recorder = recorder;
}

extern "C" fn memory(cpu: c_uint, info: u32, address: u64, data: *mut c_void) {
    let watched = unsafe { &*data.cast::<Watched>() };
    let (size, write, value) = unsafe {
        let shift = qemu_plugin_mem_size_shift(info);
        if shift > 3 {
            return;
        }
        let v = qemu_plugin_mem_get_value(info).data;
        let value = match shift {
            0 => u64::from(v.u8),
            1 => u64::from(v.u16),
            2 => u64::from(v.u32),
            _ => v.u64,
        };
        (1 << shift, qemu_plugin_mem_is_store(info), value)
    };
    let mut s = state();
    let address = if s.wide { address } else { u64::from(address as u32) };
    let stack_pointer = s.stack_pointers.get(&cpu).copied().filter(|&sp| sp != 0);
    s.recorder.access(watched.routine, write, address, size, value, stack_pointer);
}

extern "C" fn translated(tb: *mut c_void, _: *mut c_void) {
    let s = state();
    unsafe {
        for i in 0..qemu_plugin_tb_n_insns(tb) {
            let insn = qemu_plugin_tb_get_insn(tb, i);
            let pc = qemu_plugin_insn_vaddr(insn);
            let pc = if s.wide { pc } else { u64::from(pc as u32) };
            let Some(&watched) = s.instructions.get(&pc) else { continue };
            // other code runs at these addresses once an OS has taken the memory back
            let mut bytes = [0u8; 4];
            qemu_plugin_insn_data(insn, bytes.as_mut_ptr().cast(), 4);
            if u32::from_be_bytes(bytes) != watched.word {
                continue;
            }
            let data = std::ptr::from_ref(watched).cast_mut().cast();
            qemu_plugin_register_vcpu_insn_exec_cb(insn, execute, READ_REGISTERS, data);
            qemu_plugin_register_vcpu_mem_cb(insn, memory, 0, READS_AND_WRITES, data);
        }
    }
}

extern "C" fn exit(_: *mut c_void) {
    state().write(true);
}

/// The watch list's instructions, and whether it names 64-bit routines: those are written with 16 digits.
fn instructions(text: &str) -> Option<(HashMap<u64, &'static Watched>, bool)> {
    let mut all = HashMap::new();
    let mut wide = false;
    for line in text.lines() {
        let (address, bytes) = line.split_once(' ')?;
        let digits = address.strip_prefix("0x")?;
        wide |= digits.len() > 8;
        let routine = u64::from_str_radix(digits, 16).ok()?;
        let size = (bytes.len() / 2) as u64;
        for (i, chunk) in bytes.as_bytes().chunks_exact(8).enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            let pc = routine + 4 * i as u64;
            all.insert(pc, &*Box::leak(Box::new(Watched { routine, size, pc, word })));
        }
    }
    Some((all, wide))
}

fn start(arguments: &[String]) -> Result<State, String> {
    let get = |key: &str| {
        arguments.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('=')).ok_or_else(|| format!("needs {key}=FILE"))
    };
    let (routines, out) = (get("routines")?, get("out")?);
    let text = std::fs::read_to_string(routines).map_err(|e| format!("{routines}: {e}"))?;
    let (instructions, wide) = instructions(&text).ok_or_else(|| format!("{routines}: not a routine list"))?;
    let out = File::create(out).map_err(|e| format!("{out}: {e}"))?;
    Ok(State { instructions, wide, registers: HashMap::new(), stack_pointers: HashMap::new(), recorder: Recorder::new(wide), out })
}

/// # Safety
/// Called by QEMU with `argc` C strings in `argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qemu_plugin_install(id: u64, _info: *const c_void, argc: c_int, argv: *const *const c_char) -> c_int {
    let arguments: Vec<String> =
        (0..argc as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }.to_string_lossy().into_owned()).collect();
    match start(&arguments) {
        Ok(s) => {
            let _ = STATE.set(Mutex::new(s));
            unsafe {
                qemu_plugin_register_vcpu_init_cb(id, initialised, std::ptr::null_mut());
                qemu_plugin_register_vcpu_tb_trans_cb(id, translated, std::ptr::null_mut());
                qemu_plugin_register_atexit_cb(id, exit, std::ptr::null_mut());
            }
            0
        }
        Err(e) => {
            eprintln!("sgi-record: {e}");
            1
        }
    }
}
