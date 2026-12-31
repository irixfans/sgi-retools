// Gives indirect calls the argument count the instructions set up, each no wider than its register.
// Reads calls.tsv beside this script: call address, argument count; and variadics.tsv: routine, fixed parameters.
// @category recomp
import java.io.File;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.LongDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

public class CallArguments extends GhidraScript {
    @Override
    public void run() throws Exception {
        File calls = new File(getSourceFile().getParentFile().getAbsolutePath(), "calls.tsv");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        List<String[]> waiting = Files.readAllLines(calls.toPath()).stream().map(line -> line.split("\t")).collect(Collectors.toList());
        // o32 addresses and arguments are both four bytes, n64 eight
        DataType word = currentProgram.getDefaultPointerSize() == 8 ? Undefined8DataType.dataType : Undefined4DataType.dataType;
        // the most arguments each call has shown: pinning one call can make Ghidra drop another's
        Map<String, Integer> counts = new HashMap<>();
        Set<String> pinned = new HashSet<>();
        int before;
        do {
            before = pinned.size();
            Function function = null;
            HighFunction high = null;
            for (String[] field : waiting) {
                Address at = toAddr(Long.parseUnsignedLong(field[0], 16));
                Function owner = getFunctionContaining(at);
                if (owner == null || pinned.contains(field[0])) {
                    continue;
                }
                if (!owner.equals(function)) {
                    function = owner;
                    high = decompiler.decompileFunction(function, 60, monitor).getHighFunction();
                }
                if (high == null) {
                    continue;
                }
                PcodeOp call = null;
                for (var ops = high.getPcodeOps(at); ops.hasNext();) {
                    PcodeOp op = ops.next();
                    if (op.getOpcode() == PcodeOp.CALLIND) {
                        call = op;
                    }
                }
                if (call == null) {
                    continue;
                }
                int count = Math.max(counts.getOrDefault(field[0], Integer.parseInt(field[1])), call.getNumInputs() - 1);
                counts.put(field[0], count);
                // under o32 a later pass may still widen an argument, so every signature is pinned there
                if (word.getLength() == 8 && count == call.getNumInputs() - 1) {
                    continue;
                }
                ParameterDefinition[] parameters = new ParameterDefinition[count];
                for (int i = 0; i < count; i++) {
                    DataType type = i + 1 < call.getNumInputs() ? call.getInput(i + 1).getHigh().getDataType() : word;
                    // an o32 register reads as eight bytes, but passes four
                    type = type.getLength() > word.getLength() ? word : type;
                    parameters[i] = new ParameterDefinitionImpl("a" + i, type, null);
                }
                FunctionDefinitionDataType signature = new FunctionDefinitionDataType("indirect" + field[0]);
                signature.setArguments(parameters);
                DataType result = call.getOutput() == null ? word : call.getOutput().getHigh().getDataType();
                signature.setReturnType(result.getLength() > word.getLength() ? word : result);
                HighFunctionDBUtil.writeOverride(function, at, signature);
                pinned.add(field[0]);
            }
        } while (pinned.size() > before);
        int given = pinned.size();
        println("CallArguments: " + given + " indirect call signatures corrected");
        File variadics = new File(calls.getParentFile(), "variadics.tsv");
        println("CallArguments: " + formatted(decompiler, variadics) + " calls given the arguments their format names");
        decompiler.dispose();
    }

    /** Gives calls to printf-like routines the arguments their literal format converts. */
    private int formatted(DecompInterface decompiler, File variadics) throws Exception {
        int given = 0;
        // the facts know which routines are variadic; the program does not always
        for (String line : Files.readAllLines(variadics.toPath())) {
            String[] field = line.split("\t");
            Function callee = getFunctionAt(toAddr(Long.parseUnsignedLong(field[0], 16)));
            int fixed = Integer.parseInt(field[1]);
            if (callee == null) {
                continue;
            }
            for (Reference reference : getReferencesTo(callee.getEntryPoint())) {
                Address at = reference.getFromAddress();
                Function owner = getFunctionContaining(at);
                if (owner == null || !reference.getReferenceType().isCall()) {
                    continue;
                }
                HighFunction high = decompiler.decompileFunction(owner, 60, monitor).getHighFunction();
                if (high == null) {
                    continue;
                }
                for (var ops = high.getPcodeOps(at); ops.hasNext();) {
                    PcodeOp call = ops.next();
                    // the format is the last fixed parameter; input 0 is the target
                    if (call.getOpcode() != PcodeOp.CALL || call.getNumInputs() <= fixed) {
                        continue;
                    }
                    String format = text(call.getInput(fixed));
                    int count = format == null ? 0 : fixed + conversions(format);
                    // pinned even when it has them all here: a later pass can drop one
                    boolean wide = currentProgram.getDefaultPointerSize() == 8;
                    if (count == 0 || !wide && call.getNumInputs() - 1 > count && !fixesCount(format)) {
                        continue;
                    }
                    // PROM conversions such as %M are not counted, so what the call has is kept
                    if (!fixesCount(format)) {
                        count = Math.max(count, call.getNumInputs() - 1);
                    }
                    // signed and register-wide, or a sign-extended halfword is cut back to an unsigned load
                    DataType word = wide ? LongDataType.dataType : Undefined4DataType.dataType;
                    ParameterDefinition[] parameters = new ParameterDefinition[count];
                    for (int i = 0; i < count; i++) {
                        DataType type = i < Math.min(fixed, callee.getParameterCount()) ? callee.getParameter(i).getDataType() : word;
                        parameters[i] = new ParameterDefinitionImpl("a" + i, type, null);
                    }
                    FunctionDefinitionDataType signature = new FunctionDefinitionDataType("format" + at);
                    signature.setArguments(parameters);
                    signature.setReturnType(call.getOutput() == null ? VoidDataType.dataType : callee.getReturnType());
                    HighFunctionDBUtil.writeOverride(owner, at, signature);
                    given++;
                }
            }
        }
        return given;
    }

    // A format of known conversions fixes the arguments, except o32 %ll, which reads a merged 8-byte pair.
    private boolean fixesCount(String format) {
        if (currentProgram.getDefaultPointerSize() == 4 && format.contains("ll")) {
            return false;
        }
        String rest = format.replace("%%", "");
        return rest.length() - rest.replace("%", "").length() == CONVERSION.matcher(rest).results().count();
    }

    /** The string a constant pointer argument points at. */
    private String text(Varnode value) throws Exception {
        for (int depth = 0; depth < 4 && value != null && !value.isConstant(); depth++) {
            PcodeOp def = value.getDef();
            // Ghidra spells a global's address as an offset from zero, or as a cast or copy of the constant
            value = def == null ? null : def.getInput(def.getOpcode() == PcodeOp.PTRSUB ? 1 : 0);
        }
        if (value == null || !value.isConstant()) {
            return null;
        }
        Address at = toAddr(value.getOffset());
        // A PROM loaded at its uncached address passes strings by their cached one.
        if (!currentProgram.getMemory().contains(at)) {
            at = toAddr(value.getOffset() ^ 0x20000000L);
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < 512; i++, at = at.add(1)) {
            if (!currentProgram.getMemory().contains(at)) {
                return null;
            }
            byte b = getByte(at);
            if (b == 0) {
                return out.toString();
            }
            out.append((char) (b & 0xff));
        }
        return null;
    }

    private static final Pattern CONVERSION = Pattern.compile("%%|%[-+ #0]*(\\*|\\d+)?(\\.(\\*|\\d+))?[hlL]*[diouxXcspbrR]");

    private static int conversions(String format) {
        Matcher m = CONVERSION.matcher(format);
        int count = 0;
        while (m.find()) {
            if (m.group().equals("%%")) {
                continue;
            }
            count += 1 + (m.group().length() - m.group().replace("*", "").length());
            // the PROM's %r, %R and %b each take a value and the table that names its bits
            if ("rRb".indexOf(m.group().charAt(m.group().length() - 1)) >= 0) {
                count++;
            }
        }
        return count;
    }
}
