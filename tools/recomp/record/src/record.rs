//! Turns the instructions and memory accesses of watched routines into replayable calls.

use std::collections::HashMap;

/// Calls kept per routine, and reads kept per call; both bound the memory a long boot can use.
pub const CALLS: usize = 16;
pub const READS: usize = 4096;

/// One input a routine took from memory: after `calls` of its callees had returned.
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct Read {
    pub calls: usize,
    pub address: u32,
    pub size: u8,
    pub value: u64,
}

#[derive(Debug, Default, PartialEq, serde::Serialize)]
pub struct Call {
    pub routine: u32,
    pub args: [u32; 4],
    pub sp: u32,
    pub ra: u32,
    pub reads: Vec<Read>,
    /// v0 and v1 after each callee.
    pub returns: Vec<(u32, u32)>,
}

#[derive(Default)]
struct Open {
    call: Call,
    /// What the routine already knows memory holds, so only news is recorded.
    known: HashMap<u32, u8>,
    /// Where the callee it is in will come back to.
    pending: Option<u32>,
    returned: bool,
}

#[derive(Default)]
pub struct Recorder {
    open: HashMap<u32, Open>,
    kept: HashMap<u32, Vec<[u32; 4]>>,
    done: Vec<Call>,
}

/// Devices on an O2 are read afresh every time; the boot ROM among them is ordinary memory.
fn device(address: u32) -> bool {
    let physical = address & 0x1fff_ffff;
    address >> 30 == 0b10 && (0x1000_0000..0x1fc0_0000).contains(&physical)
}

fn links(word: u32) -> bool {
    let (op, rt, function) = (word >> 26, word >> 16 & 31, word & 63);
    op == 3 || (op == 0 && function == 9) || (op == 1 && rt >= 16)
}

impl Recorder {
    /// The routine's first instruction is about to run. `registers` are a0 to a3, sp and ra.
    pub fn enter(&mut self, routine: u32, size: u32, registers: [u32; 6]) {
        let done: Vec<u32> = self.open.iter().filter(|(a, o)| o.returned || **a == routine).map(|(a, _)| *a).collect();
        let [a0, a1, a2, a3, sp, ra] = registers;
        // a recursive call cuts the outer one short, so neither is usable
        let recursive = (routine..routine + size).contains(&ra);
        for address in done {
            let open = self.open.remove(&address).expect("listed above");
            if !(recursive && address == routine) {
                self.done.push(open.call);
            }
        }
        let args = [a0, a1, a2, a3];
        let kept = self.kept.entry(routine).or_default();
        if recursive || kept.len() >= CALLS || kept.contains(&args) {
            return;
        }
        kept.push(args);
        let call = Call { routine, args, sp, ra, ..Call::default() };
        self.open.insert(routine, Open { call, ..Open::default() });
    }

    /// An instruction of the routine is about to run; `result` reads v0 and v1.
    pub fn step(&mut self, routine: u32, pc: u32, word: u32, result: impl FnOnce() -> (u32, u32)) {
        let Some(open) = self.open.get_mut(&routine) else { return };
        if open.pending == Some(pc) {
            open.pending = None;
            open.call.returns.push(result());
        }
        if links(word) {
            open.pending = Some(pc + 8);
        } else if word == 0x03e0_0008 {
            open.returned = true;
        }
    }

    /// An instruction of the routine read or wrote memory.
    pub fn access(&mut self, routine: u32, write: bool, address: u32, size: u8, value: u64) {
        let Some(open) = self.open.get_mut(&routine) else { return };
        let bytes = &value.to_be_bytes()[8 - usize::from(size)..];
        // its own frame is laid out differently by every compiler, so nothing in it is an input
        let own_frame = address < open.call.sp && open.call.sp - address <= 0x1_0000;
        if device(address) {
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
        if open.call.reads.len() > READS {
            self.open.remove(&routine);
        }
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

    const AT: u32 = 0x8100_0000;
    const SP: u32 = 0x8120_0000;
    const JAL: u32 = 0x0c40_0400;
    const JR_RA: u32 = 0x03e0_0008;

    fn entered() -> Recorder {
        let mut r = Recorder::default();
        r.enter(AT, 0x40, [1, 2, 3, 4, SP, 0x8100_2000]);
        r
    }

    fn reads(r: &mut Recorder) -> Vec<(usize, u32, u64)> {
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
        r.access(AT, false, 0x8110_0000, 4, 5);
        r.access(AT, false, 0x8110_0000, 4, 5);
        r.access(AT, true, 0x8110_0004, 4, 6);
        r.access(AT, false, 0x8110_0004, 4, 6);
        r.step(AT, AT, JAL, || unreachable!());
        r.step(AT, AT + 8, 0, || (0, 0));
        r.access(AT, false, 0x8110_0004, 4, 9);
        assert_eq!(reads(&mut r), [(0, 0x8110_0000, 5), (1, 0x8110_0004, 9)]);
    }

    #[test]
    fn every_device_read_counts_and_the_own_frame_never_does() {
        let mut r = entered();
        r.access(AT, false, 0xb400_0000, 4, 1);
        r.access(AT, false, 0xb400_0000, 4, 1);
        r.access(AT, false, SP - 8, 4, 2);
        r.access(AT, false, SP + 16, 4, 3);
        assert_eq!(reads(&mut r), [(0, 0xb400_0000, 1), (0, 0xb400_0000, 1), (0, SP + 16, 3)]);
    }

    #[test]
    fn a_returned_call_is_complete_once_another_starts() {
        let mut r = entered();
        r.step(AT, AT + 0x20, JR_RA, || unreachable!());
        assert!(r.take(false).is_empty());
        r.enter(AT + 0x100, 0x40, [0; 6]);
        assert_eq!(r.take(false).iter().map(|c| c.routine).collect::<Vec<_>>(), [AT]);
    }

    #[test]
    fn calls_are_bounded_distinct_and_never_recursive() {
        let mut r = Recorder::default();
        for n in 0..40 {
            r.enter(AT, 0x40, [n / 2, 0, 0, 0, SP, 0x8100_2000]);
        }
        assert_eq!(r.take(true).len(), CALLS);
        let mut r = entered();
        r.enter(AT, 0x40, [9, 0, 0, 0, SP, AT + 8]);
        assert!(r.take(true).is_empty());
    }
}
