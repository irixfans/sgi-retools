// Before CallArguments: make the routine of synthetic.py. With the argument "check", print its C after.
// @category recomp
import java.math.BigInteger;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;

public class PointerCalls extends GhidraScript {
    @Override
    public void run() throws Exception {
        var from = currentProgram.getMinAddress();
        if (getScriptArgs().length > 0) {
            var decompiler = new DecompInterface();
            decompiler.openProgram(currentProgram);
            println(decompiler.decompileFunction(getFunctionAt(from), 60, monitor).getDecompiledFunction().getC());
            return;
        }
        var to = currentProgram.getMaxAddress();
        currentProgram.getProgramContext().setValue(currentProgram.getRegister("gp"), from, to, BigInteger.valueOf(0x88010000L));
        for (var at = from; at.compareTo(to) < 0; at = at.add(4)) {
            disassemble(at);
        }
        currentProgram.getFunctionManager().createFunction("f", from, new AddressSet(from, to), SourceType.USER_DEFINED);
    }
}
