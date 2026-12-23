// Gives indirect calls the decompiler left without arguments the count the instructions set up.
// Reads calls.tsv beside this script: call address, argument count.
// @category recomp
import java.io.File;
import java.nio.file.Files;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined4DataType;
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
            boolean bare = false;
            for (var ops = high.getPcodeOps(at); ops.hasNext();) {
                PcodeOp op = ops.next();
                bare |= op.getOpcode() == PcodeOp.CALLIND && op.getNumInputs() == 1;
            }
            if (!bare) {
                continue;
            }
            ParameterDefinition[] parameters = new ParameterDefinition[Integer.parseInt(field[1])];
            for (int i = 0; i < parameters.length; i++) {
                parameters[i] = new ParameterDefinitionImpl("a" + i, Undefined4DataType.dataType, null);
            }
            FunctionDefinitionDataType signature = new FunctionDefinitionDataType("indirect" + field[0]);
            signature.setArguments(parameters);
            signature.setReturnType(Undefined4DataType.dataType);
            HighFunctionDBUtil.writeOverride(function, at, signature);
            given++;
        }
        decompiler.dispose();
        println("CallArguments: " + given + " indirect calls given arguments");
    }
}
