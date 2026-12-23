// Make the decompiler show every store to a board's command window.
//
// The decompiler treats a store to a plain address as a variable write and
// drops one that a later store to the same address overwrites, so a routine
// that sends ten words to one FIFO address decompiles to one. Memory the
// program declares volatile is never merged. This script declares address
// ranges volatile by creating, or marking, memory blocks over them. Run it
// before the decompile script (as a pre- or post-script, after the program is
// imported and before any decompile).
//
// Arguments: START-END[,START-END...]   hex addresses, END exclusive
//   MarkVolatileWindows.java 10000-11000,4000-8000
// Each stretch of a range that no block covers becomes a new uninitialized
// read/write block named volatile_<start>. A data block the range touches is
// marked volatile as a whole (a block cannot be split here); a code block is
// left alone unless the range lies inside it.
//
// This fixes an address that is a constant: a window mapped at a fixed
// process address. A FIFO reached through a pointer loaded from a record
// (store through *(ctx+N)) is not merged by the decompiler, so it needs no
// range; check the count of stores in the decompile against the assembly.
// @category RE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;

public class MarkVolatileWindows extends GhidraScript {
    private void mark(MemoryBlock b) throws Exception {
        b.setVolatile(true);
        println("MarkVolatileWindows: " + b.getName() + " " + b.getStart() + "-" + b.getEnd() + " volatile");
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 1) { printerr("usage: START-END[,START-END...]"); return; }
        Memory mem = currentProgram.getMemory();
        for (String r : a[0].split(",")) {
            String[] se = r.split("-");
            long start = Long.parseUnsignedLong(se[0], 16), end = Long.parseUnsignedLong(se[1], 16);
            Address s = toAddr(start), last = toAddr(end - 1);
            // The range may surround loaded blocks, such as a RAM copy of code in uncached space: cover the
            // gaps between them.
            AddressSet gaps = new AddressSet(s, last);
            for (MemoryBlock b : mem.getBlocks()) {
                if (!gaps.intersects(b.getStart(), b.getEnd())) continue;
                // code is left alone unless the whole range is inside it, which asks for that block
                if (!b.isExecute() || b.contains(s) && b.contains(last)) mark(b);
                gaps.delete(b.getStart(), b.getEnd());
            }
            for (AddressRange gap : gaps) {
                Address from = gap.getMinAddress();
                MemoryBlock b = mem.createUninitializedBlock("volatile_" + Long.toHexString(from.getOffset()), from,
                    gap.getLength(), false);
                b.setRead(true);
                b.setWrite(true);
                mark(b);
            }
        }
    }
}
