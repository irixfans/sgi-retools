// Gives indirect calls the argument count the instructions set up, each no wider than its register.
// Reads calls.tsv beside this script: call address, argument count.
// @category recomp
import java.io.File;
import java.nio.file.Files;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.PcodeOp;

public class CallArguments extends GhidraScript {
    @Override
    public void run() throws Exception {
        File calls = new File(getSourceFile().getParentFile().getAbsolutePath(), "calls.tsv");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        Function function = null;
        HighFunction high = null;
        int given = 0;
        for (String line : Files.readAllLines(calls.toPath())) {
            String[] field = line.split("\t");
            Address at = toAddr(Long.parseUnsignedLong(field[0], 16));
            Function owner = getFunctionContaining(at);
            if (owner == null) {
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
            // o32 addresses and arguments are both four bytes, n64 eight
            DataType word = currentProgram.getDefaultPointerSize() == 8 ? Undefined8DataType.dataType : Undefined4DataType.dataType;
            int count = Math.max(Integer.parseInt(field[1]), call.getNumInputs() - 1);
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
            given++;
        }
        decompiler.dispose();
        println("CallArguments: " + given + " indirect call signatures corrected");
    }
}
