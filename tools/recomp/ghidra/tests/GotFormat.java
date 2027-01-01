// Set up a call whose format address is derived from an initialized GP slot.
// @category recomp
import java.math.BigInteger;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;

public class GotFormat extends GhidraScript {
    private void define(Address start, Address end, String name) throws Exception {
        for (var at = start; at.compareTo(end) <= 0; at = at.add(4)) disassemble(at);
        currentProgram.getFunctionManager().createFunction(name, start, new AddressSet(start, end), SourceType.USER_DEFINED);
    }

    @Override
    public void run() throws Exception {
        var start = currentProgram.getMinAddress();
        var printf = start.add(0x80);
        boolean branch = getInt(start.add(8)) >>> 26 == 5;
        if (getScriptArgs().length > 0) {
            var decompiler = new DecompInterface();
            decompiler.openProgram(currentProgram);
            var high = decompiler.decompileFunction(getFunctionAt(start), 60, monitor).getHighFunction();
            for (var ops = high.getPcodeOps(start.add(branch ? 40 : 32)); ops.hasNext();) {
                var op = ops.next();
                if (op.getOpcode() == PcodeOp.CALL && op.getNumInputs() == 5) {
                    println("GOT printf has four arguments");
                }
            }
            decompiler.dispose();
            return;
        }
        var gp = currentProgram.getRegister("gp");
        currentProgram.getProgramContext().setValue(gp, start, currentProgram.getMaxAddress(), BigInteger.valueOf(0x88010000L));
        define(start, start.add(branch ? 59 : 51), "show");
        define(printf, printf.add(7), "printf");
        define(start.add(0x90), start.add(0x97), "prepare");
        var signature = new FunctionDefinitionDataType("printf");
        signature.setArguments(new ParameterDefinition[] {
            new ParameterDefinitionImpl("format", new PointerDataType(CharDataType.dataType), null)
        });
        signature.setReturnType(VoidDataType.dataType);
        new ApplyFunctionSignatureCmd(printf, signature, SourceType.USER_DEFINED).applyTo(currentProgram, monitor);
    }
}
