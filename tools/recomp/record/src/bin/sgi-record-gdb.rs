//! The recorder for emulators without QEMU's plugins: it drives their GDB stub.
//!
//! `sgi-record-gdb --connect HOST:PORT --routines FILE --out FILE`

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::TcpStream;

#[path = "../record.rs"]
mod record;
use record::Recorder;

/// Instructions followed per call; a routine polling a device for longer is dropped.
const STEPS: usize = 20_000;
const PC: usize = 37;
/// Stops at one address before its breakpoint is dropped: a stop is slow, and a routine called with the same
/// arguments never fills its quota.
const ENTRIES: u32 = 20;

/// What the recorder needs of a stopped machine.
trait Target {
    /// The 32 general registers and the program counter.
    fn registers(&mut self) -> Option<([u64; 32], u64)>;
    fn memory(&mut self, address: u64, size: usize) -> Option<u64>;
    fn breakpoint(&mut self, address: u64, set: bool) -> Option<()>;
    fn step(&mut self) -> Option<()>;
    fn resume(&mut self) -> Option<()>;
}

struct Routine {
    size: u64,
    first: u32,
    words: Vec<u32>,
}

struct Session<T> {
    target: T,
    routines: HashMap<u64, Routine>,
    wide: bool,
    recorder: Recorder,
    out: Box<dyn std::io::Write>,
    entries: HashSet<u64>,
    /// Stops at each address.
    hits: HashMap<u64, u32>,
}

struct Access {
    write: bool,
    address: u64,
    size: u8,
    register: usize,
    /// Read from memory rather than the register: the unaligned loads fill only part of it.
    partial: bool,
}

/// The general-register load or store `word` makes; None for every other instruction.
fn access(word: u32, registers: &[u64; 32]) -> Option<Access> {
    let (op, base, register) = (word >> 26, (word >> 21 & 31) as usize, (word >> 16 & 31) as usize);
    let (write, size, partial) = match op {
        32 | 36 => (false, 1, false),
        33 | 37 => (false, 2, false),
        35 | 39 | 48 => (false, 4, false),
        52 | 55 => (false, 8, false),
        34 | 38 => (false, 4, true),
        26 | 27 => (false, 8, true),
        40 => (true, 1, false),
        41 => (true, 2, false),
        43 | 56 => (true, 4, false),
        60 | 63 => (true, 8, false),
        _ => return None,
    };
    let mut address = registers[base].wrapping_add(word as i16 as u64);
    if partial {
        address &= !u64::from(size - 1);
    }
    Some(Access { write, address, size, register, partial })
}

fn branches(word: u32) -> bool {
    let (op, function) = (word >> 26, word & 63);
    matches!(op, 1..=7 | 20..=23) || (op == 0 && matches!(function, 8 | 9)) || (op == 17 && word >> 21 & 31 == 8)
}

impl<T: Target> Session<T> {
    fn narrow(&self, address: u64) -> u64 {
        if self.wide { address } else { u64::from(address as u32) }
    }

    fn extend(&self, address: u64) -> u64 {
        if self.wide { address } else { address as i32 as i64 as u64 }
    }

    /// Runs until the machine goes away.
    fn run(&mut self) -> Option<()> {
        for routine in self.entries.clone() {
            let at = self.extend(routine);
            self.target.breakpoint(at, true)?;
        }
        while !self.entries.is_empty() {
            self.target.resume()?;
            let (_, pc) = self.target.registers()?;
            self.enter(self.narrow(pc))?;
        }
        Some(())
    }

    /// Counts a stop at `at`, and stops watching `routine` once there have been too many.
    fn drop_if_hot(&mut self, at: u64, routine: u64) -> Option<()> {
        let hits = self.hits.entry(at).or_insert(0);
        *hits += 1;
        if (*hits >= ENTRIES || self.recorder.full(routine)) && self.entries.remove(&routine) {
            let entry = self.extend(routine);
            self.target.breakpoint(entry, false)?;
        }
        Some(())
    }

    fn enter(&mut self, at: u64) -> Option<()> {
        let Some(routine) = self.routines.get(&at) else {
            // iris stops at the cached alias of an uncached breakpoint too, where nothing is watched
            let alias = at ^ 0x2000_0000;
            return if self.entries.contains(&alias) { self.drop_if_hot(at, alias) } else { Some(()) };
        };
        let (size, first) = (routine.size, routine.first);
        // other code runs at these addresses once an OS has taken the memory back
        if self.target.memory(self.extend(at), 4)? != u64::from(first) {
            return Some(());
        }
        let (r, _) = self.target.registers()?;
        let count = if self.wide { 8 } else { 4 };
        let args: Vec<u64> = r[4..4 + count].iter().map(|&v| self.narrow(v)).collect();
        self.recorder.enter(at, size, &args, self.narrow(r[29]), self.narrow(r[31]));
        self.write(false);
        self.drop_if_hot(at, at)?;
        if self.recorder.recording(at) { self.follow(at) } else { Some(()) }
    }

    /// Steps through one call, running its callees at full speed.
    fn follow(&mut self, routine: u64) -> Option<()> {
        // where the callee being entered comes back to; a stub may stop between a jump and its delay slot
        let mut back = None;
        for _ in 0..STEPS {
            let (r, pc) = self.target.registers()?;
            let pc = self.narrow(pc);
            let index = pc.checked_sub(routine).map(|o| (o / 4) as usize);
            let words = &self.routines[&routine].words;
            let Some(&word) = index.and_then(|i| words.get(i)) else { return Some(()) };
            // a stub runs a branch and its delay slot as one step
            let slot = branches(word).then(|| words.get(index.unwrap() + 1).copied()).flatten();
            self.recorder.step(routine, pc, word, || (self_narrow(self.wide, r[2]), self_narrow(self.wide, r[3])));
            let found: Vec<Access> = [Some(word), slot].into_iter().flatten().filter_map(|w| access(w, &r)).collect();
            self.target.step()?;
            let (after, next) = self.target.registers()?;
            let next = self.narrow(next);
            if slot.is_none() || next != pc + 4 {
                for a in found {
                    let value = match (a.partial, a.write) {
                        (true, _) => self.target.memory(self.extend(a.address), a.size.into())?,
                        (false, true) => r[a.register],
                        (false, false) => after[a.register],
                    };
                    let value = value & (u64::MAX >> (64 - 8 * u32::from(a.size)));
                    let address = self.narrow(a.address);
                    let stack_pointer = Some(self.narrow(r[29]));
                    self.recorder.access(routine, a.write, address, a.size, value, stack_pointer);
                }
            }
            if record::links(word) {
                back = Some(pc + 8);
            }
            if !(routine..routine + self.routines[&routine].size).contains(&next) {
                let Some(back) = back.take() else { return Some(()) };
                self.finish_callee(back)?;
            }
        }
        self.recorder.drop_call(routine);
        Some(())
    }

    fn finish_callee(&mut self, back: u64) -> Option<()> {
        let at = self.extend(back);
        self.target.breakpoint(at, true)?;
        loop {
            self.target.resume()?;
            let (_, pc) = self.target.registers()?;
            let pc = self.narrow(pc);
            if pc == back {
                break;
            }
            self.enter(pc)?;
        }
        self.target.breakpoint(at, false)
    }

    fn write(&mut self, all: bool) {
        for call in self.recorder.take(all) {
            let line = serde_json::to_string(&call).expect("plain data");
            writeln!(self.out, "{line}").expect("cannot write the recording");
        }
    }
}

fn self_narrow(wide: bool, value: u64) -> u64 {
    if wide { value } else { u64::from(value as u32) }
}

/// The routines of a watch list, and whether they are 64-bit ones: those are written with 16 digits.
fn routines(text: &str) -> Option<(HashMap<u64, Routine>, bool)> {
    let (mut all, mut wide) = (HashMap::new(), false);
    for line in text.lines() {
        let (address, bytes) = line.split_once(' ')?;
        let digits = address.strip_prefix("0x")?;
        wide |= digits.len() > 8;
        let words: Vec<u32> = bytes.as_bytes().chunks_exact(8).map(|c| u32::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect::<Option<_>>()?;
        let first = *words.first()?;
        all.insert(u64::from_str_radix(digits, 16).ok()?, Routine { size: 4 * words.len() as u64, first, words });
    }
    Some((all, wide))
}

/// A GDB remote serial protocol connection.
struct Stub {
    stream: TcpStream,
    /// Hex digits per register, found at the first stop.
    digits: usize,
}

fn frame(packet: &str) -> String {
    let sum = packet.bytes().fold(0u8, u8::wrapping_add);
    format!("${packet}#{sum:02x}")
}

/// Run-length encoding: `*n` repeats the character before it n - 29 times.
fn expand(packet: &str) -> String {
    let mut out = String::new();
    let mut chars = packet.chars();
    while let Some(c) = chars.next() {
        match (c, out.chars().last()) {
            ('*', Some(last)) => {
                let count = chars.next().map_or(0, |n| (n as u32).saturating_sub(29));
                out.extend(std::iter::repeat_n(last, count as usize));
            }
            _ => out.push(c),
        }
    }
    out
}

impl Stub {
    fn byte(&mut self) -> Option<u8> {
        let mut b = [0];
        self.stream.read_exact(&mut b).ok()?;
        Some(b[0])
    }

    fn ask(&mut self, packet: &str) -> Option<String> {
        self.stream.write_all(frame(packet).as_bytes()).ok()?;
        while self.byte()? != b'$' {}
        let mut reply = Vec::new();
        loop {
            match self.byte()? {
                b'#' => break,
                b => reply.push(b),
            }
        }
        self.byte()?;
        self.byte()?;
        self.stream.write_all(b"+").ok()?;
        Some(expand(std::str::from_utf8(&reply).ok()?))
    }

    fn stopped(&mut self, command: &str) -> Option<()> {
        let reply = self.ask(command)?;
        reply.starts_with(['S', 'T']).then_some(())
    }
}

fn register(reply: &str, digits: usize, n: usize) -> Option<u64> {
    let text = reply.get(n * digits..(n + 1) * digits)?;
    let value = u64::from_str_radix(text, 16).ok()?;
    Some(if digits == 8 { value as u32 as i32 as i64 as u64 } else { value })
}

impl Target for Stub {
    fn registers(&mut self) -> Option<([u64; 32], u64)> {
        let reply = self.ask("g")?;
        let mut r = [0; 32];
        for (n, slot) in r.iter_mut().enumerate() {
            *slot = register(&reply, self.digits, n)?;
        }
        Some((r, register(&reply, self.digits, PC)?))
    }

    fn memory(&mut self, address: u64, size: usize) -> Option<u64> {
        let reply = self.ask(&format!("m{address:x},{size:x}"))?;
        u64::from_str_radix(&reply, 16).ok().filter(|_| reply.len() == 2 * size)
    }

    fn breakpoint(&mut self, address: u64, set: bool) -> Option<()> {
        let z = if set { 'Z' } else { 'z' };
        (self.ask(&format!("{z}0,{address:x},4"))? == "OK").then_some(())
    }

    fn step(&mut self) -> Option<()> {
        self.stopped("s")
    }

    fn resume(&mut self) -> Option<()> {
        self.stopped("c")
    }
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (mut connect, mut list, mut out, mut digits) = (None, None, None, 16);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--connect" => connect = Some(value),
            "--routines" => list = Some(value),
            "--out" => out = Some(value),
            "--register-bits" => digits = value.parse::<usize>().map_err(|e| e.to_string())? / 4,
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let usage = "usage: sgi-record-gdb --connect HOST:PORT --routines FILE --out FILE [--register-bits 32|64]";
    let (connect, list, out) = (connect.ok_or(usage)?, list.ok_or(usage)?, out.ok_or(usage)?);
    let text = std::fs::read_to_string(&list).map_err(|e| format!("{list}: {e}"))?;
    let (routines, wide) = routines(&text).ok_or(format!("{list}: not a routine list"))?;
    let out = std::fs::File::create(&out).map_err(|e| format!("{out}: {e}"))?;
    let stream = TcpStream::connect(&connect).map_err(|e| format!("{connect}: {e}"))?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let entries = routines.keys().copied().collect();
    let mut session = Session { target: Stub { stream, digits }, routines, wide, recorder: Recorder::new(wide), out: Box::new(out), entries, hits: HashMap::new() };
    session.run();
    session.write(true);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0x8100_0000;
    const CALLEE: u64 = 0x8100_0100;

    /// A machine that replays the states it was given: a step or a resume moves to the next one that fits.
    struct Fake {
        states: Vec<([u64; 32], u64)>,
        now: usize,
        breakpoints: HashSet<u64>,
        first: u32,
    }

    fn extend(a: u64) -> u64 {
        a as i32 as i64 as u64
    }

    impl Target for Fake {
        fn registers(&mut self) -> Option<([u64; 32], u64)> {
            self.states.get(self.now).map(|(r, pc)| (*r, extend(*pc)))
        }
        fn memory(&mut self, _: u64, _: usize) -> Option<u64> {
            Some(self.first.into())
        }
        fn breakpoint(&mut self, address: u64, set: bool) -> Option<()> {
            let at = u64::from(address as u32);
            if set { self.breakpoints.insert(at) } else { self.breakpoints.remove(&at) };
            Some(())
        }
        fn step(&mut self) -> Option<()> {
            self.now += 1;
            (self.now < self.states.len()).then_some(())
        }
        fn resume(&mut self) -> Option<()> {
            self.step()?;
            while !self.breakpoints.contains(&self.states[self.now].1) {
                self.step()?;
            }
            Some(())
        }
    }

    #[derive(Clone, Default)]
    struct Sink(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn recorded(words: Vec<u32>, states: Vec<([u64; 32], u64)>) -> serde_json::Value {
        let first = words[0];
        let routines = HashMap::from([(AT, Routine { size: 4 * words.len() as u64, first, words })]);
        let sink = Sink::default();
        let target = Fake { states, now: 0, breakpoints: HashSet::new(), first };
        let mut session = Session { target, routines, wide: false, recorder: Recorder::new(false), out: Box::new(sink.clone()), entries: HashSet::from([AT]), hits: HashMap::new() };
        session.run();
        session.write(true);
        let line = String::from_utf8(sink.0.borrow().clone()).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    #[test]
    fn a_call_is_recorded_with_its_loads_and_its_callees_result() {
        // lw v0,0(a0); jal callee; lw a1,4(a0); jr ra; nop
        let words = vec![0x8c82_0000, 0x0c40_0040, 0x8c85_0004, 0x03e0_0008, 0];
        let state = |pc: u64, set: &[(usize, u64)]| {
            let mut r = [0; 32];
            (r[4], r[29], r[31]) = (0x8110_0000, 0x8120_0000, 0x8100_2000);
            set.iter().for_each(|&(n, v)| r[n] = v);
            (r, pc)
        };
        let states = vec![
            state(0, &[]),
            state(AT, &[]),
            state(AT + 4, &[(2, 5)]),
            // the step over jal ran its delay slot too
            state(CALLEE, &[(5, 6)]),
            state(AT + 12, &[(2, 9)]),
            state(0x8100_2000, &[(2, 9)]),
        ];
        let call = recorded(words, states);
        assert_eq!(call["routine"], AT);
        assert_eq!(call["returns"], serde_json::json!([[9, 0]]));
        let reads: Vec<_> = call["reads"].as_array().unwrap().iter().map(|r| (r["address"].as_u64().unwrap(), r["value"].as_u64().unwrap())).collect();
        assert_eq!(reads, [(0x8110_0000, 5), (0x8110_0004, 6)]);
    }

    #[test]
    fn a_stub_that_stops_in_a_delay_slot_still_gets_the_callees_result() {
        // jal callee; nop; jr ra; nop
        let words = vec![0x0c40_0040, 0, 0x03e0_0008, 0];
        let state = |pc: u64, v0: u64| {
            let mut r = [0; 32];
            r[2] = v0;
            (r, pc)
        };
        let states = vec![state(0, 0), state(AT, 0), state(AT + 4, 0), state(CALLEE, 0), state(AT + 8, 9), state(AT + 12, 9), state(0x8100_2000, 9)];
        let call = recorded(words, states);
        assert_eq!(call["returns"], serde_json::json!([[9, 0]]));
    }

    #[test]
    fn a_routine_stopped_at_too_often_is_no_longer_watched() {
        for at in [AT, AT ^ 0x2000_0000] {
            let routines = HashMap::from([(AT, Routine { size: 4, first: 0, words: vec![0] })]);
            let target = Fake { states: Vec::new(), now: 0, breakpoints: HashSet::from([AT]), first: 1 };
            let mut session = Session { target, routines, wide: false, recorder: Recorder::new(false), out: Box::new(Sink::default()), entries: HashSet::from([AT]), hits: HashMap::new() };
            for _ in 0..ENTRIES {
                session.enter(at);
            }
            // a first word that does not match means other code holds the address, which is not counted
            assert_eq!(session.entries.contains(&AT), at == AT, "{at:#x}");
        }
    }

    #[test]
    fn packets_are_framed_and_run_lengths_expanded() {
        assert_eq!(frame("g"), "$g#67");
        assert_eq!(expand("0* 1"), "00001");
    }
}
