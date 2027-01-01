//! Turns the instructions and memory accesses of watched routines into replayable calls.

use std::collections::HashMap;

/// Calls kept per routine, and reads kept per call; both bound the memory a long boot can use.
pub const CALLS: usize = 16;
pub const READS: usize = 4096;

/// One input a routine took from memory: after `calls` of its callees had returned.
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct Read {
    pub calls: usize,
    pub address: u64,
    pub size: u8,
    pub value: u64,
}

/// A callee's write into the caller's frame, relative to a register argument.
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct StackWrite {
    pub calls: usize,
    pub argument: usize,
    pub offset: u64,
    pub size: u8,
    pub value: u64,
}

#[derive(Debug, Default, PartialEq, serde::Serialize)]
pub struct Call {
    pub routine: u64,
    pub args: Vec<u64>,
    pub sp: u64,
    pub ra: u64,
    /// The recorder reached this routine's return instruction.
    pub returned: bool,
    pub reads: Vec<Read>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stack_writes: Vec<StackWrite>,
    /// v0 and v1 after each callee.
    pub returns: Vec<(u64, u64)>,
}

#[derive(Default)]
struct Open {
    call: Call,
    /// What the routine already knows memory holds, so only news is recorded.
    known: HashMap<u64, u8>,
    /// Where the callee it is in will come back to.
    pending: Option<u64>,
}

#[derive(Default)]
pub struct Recorder {
    /// The routines are 64-bit ones.
    wide: bool,
    open: HashMap<u64, Open>,
    kept: HashMap<u64, Vec<Vec<u64>>>,
    done: Vec<Call>,
}

/// Registers are read afresh every time. On an O2 the boot ROM among them is ordinary memory; a 64-bit machine's
/// are what it reaches uncached in IO space, as the checker has it.
fn device(wide: bool, address: u64) -> bool {
    // a 64-bit image in the compatibility segments reads devices through KSEG1
    if wide && address >> 32 != 0xffff_ffff {
        return address >> 62 == 0b10 && address >> 59 & 7 == 2 && address >> 57 & 3 != 3;
    }
    let physical = address & 0x1fff_ffff;
    // Octane's HEART sits just below the window a 32-bit machine's devices start at
    let low = if wide { 0x0ff0_0000 } else { 0x1000_0000 };
    address >> 30 & 3 == 0b10 && (low..0x1fc0_0000).contains(&physical)
}

pub fn links(word: u32) -> bool {
    let (op, rt, function) = (word >> 26, word >> 16 & 31, word & 63);
    op == 3 || (op == 0 && function == 9) || (op == 1 && rt >= 16)
}

impl Recorder {
    pub fn new(wide: bool) -> Recorder {
        Recorder { wide, ..Recorder::default() }
    }

    /// The routine's first instruction is about to run. `args` are its argument registers.
    pub fn enter(&mut self, routine: u64, size: u64, args: &[u64], sp: u64, ra: u64) {
        let done: Vec<u64> = self.open.iter().filter(|(a, o)| o.call.returned || **a == routine).map(|(a, _)| *a).collect();
        // a recursive call cuts the outer one short, so neither is usable
        let recursive = (routine..routine + size).contains(&ra);
        for address in done {
            let open = self.open.remove(&address).expect("listed above");
            if !(recursive && address == routine) {
                self.done.push(open.call);
            }
        }
        let args = args.to_vec();
        let kept = self.kept.entry(routine).or_default();
        if recursive || kept.len() >= CALLS || kept.contains(&args) {
            return;
        }
        kept.push(args.clone());
        let call = Call { routine, args, sp, ra, ..Call::default() };
        self.open.insert(routine, Open { call, ..Open::default() });
    }

    /// An instruction of the routine is about to run; `result` reads v0 and v1.
    pub fn step(&mut self, routine: u64, pc: u64, word: u32, result: impl FnOnce() -> (u64, u64)) {
        let Some(open) = self.open.get_mut(&routine) else { return };
        if open.pending == Some(pc) {
            open.pending = None;
            open.call.returns.push(result());
        }
        if links(word) {
            open.pending = Some(pc + 8);
        } else if word == 0x03e0_0008 {
            open.call.returned = true;
        }
    }

    fn stack_write(&mut self, routine: u64, address: u64, size: u8, value: u64) {
        let mut child = routine;
        for _ in 0..self.open.len() {
            let Some(callee) = self.open.get(&child) else { return };
            if address < callee.call.sp {
                return;
            }
            let mut callers = self.open.iter().filter(|(at, o)| **at != child && o.pending == Some(callee.call.ra));
            let Some((&caller, open)) = callers.next() else { return };
            if callers.next().is_some() {
                return;
            }
            let frame = callee.call.sp..open.call.sp;
            if frame.contains(&address) && address.saturating_add(u64::from(size)) <= frame.end {
                let Some((argument, &base)) = callee.call.args.iter().enumerate()
                    .filter(|(_, base)| frame.contains(*base) && **base <= address)
                    .max_by_key(|(_, base)| **base) else { return };
                let write = StackWrite { calls: open.call.returns.len() + 1, argument, offset: address - base, size, value };
                let caller_open = self.open.get_mut(&caller).expect("call is open");
                caller_open.call.stack_writes.push(write);
                if caller_open.call.reads.len() + caller_open.call.stack_writes.len() > READS {
                    self.open.remove(&caller);
                }
                return;
            }
            child = caller;
        }
    }

    /// An instruction of the routine read or wrote memory.
    pub fn access(&mut self, routine: u64, write: bool, address: u64, size: u8, value: u64, stack_pointer: Option<u64>) {
        if write {
            self.stack_write(routine, address, size, value);
        }
        let Some(open) = self.open.get_mut(&routine) else { return };
        let bytes = &value.to_be_bytes()[8 - usize::from(size)..];
        // its own frame is laid out differently by every compiler, so nothing in it is an input
        let own_frame = stack_pointer.is_some_and(|sp| (sp..open.call.sp).contains(&address));
        if device(self.wide, address) {
            if !write {
                open.call.reads.push(Read { calls: open.call.returns.len(), address, size, value });
            }
        } else if !own_frame {
            let news = !write && bytes.iter().zip(address..).any(|(b, a)| open.known.get(&a) != Some(b));
            open.known.extend(bytes.iter().zip(address..).map(|(b, a)| (a, *b)));
            if news {
                open.call.reads.push(Read { calls: open.call.returns.len(), address, size, value });
            }
        }
        if open.call.reads.len() + open.call.stack_writes.len() > READS {
            self.open.remove(&routine);
        }
    }

    // the GDB recorder's use; the plugin records whatever runs
    #[allow(dead_code)]
    pub fn full(&self, routine: u64) -> bool {
        self.kept.get(&routine).is_some_and(|k| k.len() >= CALLS)
    }

    #[allow(dead_code)]
    pub fn recording(&self, routine: u64) -> bool {
        self.open.get(&routine).is_some_and(|o| !o.call.returned)
    }

    #[allow(dead_code)]
    pub fn drop_call(&mut self, routine: u64) {
        self.open.remove(&routine);
    }

    /// Calls that are complete; `all` at exit takes the unfinished ones too.
    pub fn take(&mut self, all: bool) -> Vec<Call> {
        if all {
            self.done.extend(self.open.drain().map(|(_, o)| o.call));
        }
        std::mem::take(&mut self.done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0x8100_0000;
    const SP: u64 = 0x8120_0000;
    const JAL: u32 = 0x0c40_0400;
    const JR_RA: u32 = 0x03e0_0008;

    fn entered() -> Recorder {
        let mut r = Recorder::default();
        r.enter(AT, 0x40, &[1, 2, 3, 4], SP, 0x8100_2000);
        r
    }

    fn reads(r: &mut Recorder) -> Vec<(usize, u64, u64)> {
        r.take(true).remove(0).reads.iter().map(|x| (x.calls, x.address, x.value)).collect()
    }

    #[test]
    fn a_callee_return_is_taken_when_control_comes_back_and_not_before() {
        let mut r = entered();
        r.step(AT, AT, JAL, || unreachable!());
        r.step(AT, AT + 4, 0, || unreachable!());
        r.step(AT, AT + 8, 0, || (7, 8));
        assert_eq!(r.take(true).remove(0).returns, [(7, 8)]);
    }

    #[test]
    fn memory_is_recorded_when_it_holds_something_the_routine_does_not_know() {
        let mut r = entered();
        r.access(AT, false, 0x8110_0000, 4, 5, Some(SP));
        r.access(AT, false, 0x8110_0000, 4, 5, Some(SP));
        r.access(AT, true, 0x8110_0004, 4, 6, Some(SP));
        r.access(AT, false, 0x8110_0004, 4, 6, Some(SP));
        r.step(AT, AT, JAL, || unreachable!());
        r.step(AT, AT + 8, 0, || (0, 0));
        r.access(AT, false, 0x8110_0004, 4, 9, Some(SP));
        assert_eq!(reads(&mut r), [(0, 0x8110_0000, 5), (1, 0x8110_0004, 9)]);
    }

    #[test]
    fn every_device_read_counts_and_the_own_frame_never_does() {
        let mut r = entered();
        r.access(AT, false, 0xb400_0000, 4, 1, Some(SP));
        r.access(AT, false, 0xb400_0000, 4, 1, Some(SP));
        r.access(AT, false, SP - 8, 4, 2, Some(SP - 32));
        r.access(AT, false, SP + 16, 4, 3, Some(SP - 32));
        assert_eq!(reads(&mut r), [(0, 0xb400_0000, 1), (0, 0xb400_0000, 1), (0, SP + 16, 3)]);
    }

    #[test]
    fn a_read_below_the_live_stack_frame_is_an_input() {
        let mut r = entered();
        r.access(AT, false, SP - 0x4678, 4, 5, Some(SP - 0x130));
        r.access(AT, false, SP - 8, 4, 9, Some(SP - 0x130));
        assert_eq!(reads(&mut r), [(0, SP - 0x4678, 5)]);
    }

    #[test]
    fn a_callee_write_to_the_callers_stack_is_relative_to_its_argument() {
        let wrapper = AT + 0x400;
        let callee = AT + 0x800;
        let buffer = SP - 16;
        let mut r = entered();
        r.step(AT, AT, JAL, || unreachable!());
        r.enter(wrapper, 0x40, &[buffer], SP - 32, AT + 8);
        r.step(wrapper, wrapper, JAL, || unreachable!());
        r.enter(callee, 0x40, &[buffer], SP - 64, wrapper + 8);
        r.access(callee, true, buffer + 1, 1, 0x39, Some(SP - 96));
        r.access(callee, true, SP - 80, 1, 0x30, Some(SP - 96));
        r.step(wrapper, wrapper + 8, 0, || (buffer, 0));
        r.step(AT, AT + 8, 0, || (buffer, 0));
        let caller = r.take(true).into_iter().find(|call| call.routine == AT).unwrap();
        assert_eq!(
            serde_json::to_value(caller).unwrap()["stack_writes"],
            serde_json::json!([{ "calls": 1, "argument": 0, "offset": 1, "size": 1, "value": 0x39 }]),
        );
    }

    #[test]
    fn a_returned_call_is_complete_once_another_starts() {
        let mut r = entered();
        r.step(AT, AT + 0x20, JR_RA, || unreachable!());
        assert!(r.take(false).is_empty());
        r.enter(AT + 0x100, 0x40, &[0; 4], 0, 0);
        assert_eq!(r.take(false).iter().map(|c| c.routine).collect::<Vec<_>>(), [AT]);
    }

    #[test]
    fn a_shutdown_recording_says_whether_the_routine_returned() {
        let open = entered().take(true).remove(0);
        let mut recorder = entered();
        recorder.step(AT, AT + 0x20, JR_RA, || unreachable!());
        let returned = recorder.take(true).remove(0);
        assert_eq!(serde_json::to_value(open).unwrap().get("returned"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(serde_json::to_value(returned).unwrap().get("returned"), Some(&serde_json::Value::Bool(true)));
    }

    #[test]
    fn calls_are_bounded_distinct_and_never_recursive() {
        let mut r = Recorder::default();
        for n in 0..40 {
            r.enter(AT, 0x40, &[n / 2, 0, 0, 0], SP, 0x8100_2000);
        }
        assert_eq!(r.take(true).len(), CALLS);
        let mut r = entered();
        r.enter(AT, 0x40, &[9, 0, 0, 0], SP, AT + 8);
        assert!(r.take(true).is_empty());
    }

    #[test]
    fn a_64_bit_routine_keeps_eight_arguments_and_whole_addresses() {
        const AT: u64 = 0xc000_0000_1fc0_0000;
        const SP: u64 = 0xa800_0000_0120_0000;
        const UALIAS: u64 = 0x9200_0000_0100_0000;
        let mut r = Recorder::new(true);
        r.enter(AT, 0x40, &[1, 2, 3, 4, 5, 6, 7, 8], SP, AT + 0x1000);
        for _ in 0..2 {
            // uncached IO space is a register, cached memory is not
            r.access(AT, false, UALIAS, 8, 1, Some(SP));
            r.access(AT, false, SP + 8, 8, 2, Some(SP));
        }
        r.access(AT, false, SP - 8, 8, 3, Some(SP - 32));
        let call = r.take(true).remove(0);
        assert_eq!(call.args, [1, 2, 3, 4, 5, 6, 7, 8]);
        let reads: Vec<_> = call.reads.iter().map(|x| (x.address, x.value)).collect();
        assert_eq!(reads, [(UALIAS, 1), (SP + 8, 2), (UALIAS, 1)]);
    }

    #[test]
    fn a_64_bit_routine_reads_devices_through_sign_extended_kseg1() {
        const IOC3: u64 = 0xffff_ffff_bf60_0000;
        let mut r = Recorder::new(true);
        r.enter(0xffff_ffff_bfc0_0000, 0x40, &[0; 8], 0xa800_0000_0120_0000, 0);
        r.access(0xffff_ffff_bfc0_0000, false, IOC3, 4, 1, None);
        r.access(0xffff_ffff_bfc0_0000, false, IOC3, 4, 1, None);
        for _ in 0..2 {
            r.access(0xffff_ffff_bfc0_0000, false, 0xffff_ffff_aff2_0000, 8, 1, None);
        }
        assert_eq!(r.take(true).remove(0).reads.len(), 4);
    }
}
