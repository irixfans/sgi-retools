// As the shared-return analysis leaves a jump into a routine's own body: a function at the target and the
// jump overridden as a tail call. With the argument "check", report what is left of the override.
// @category SGI
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FlowOverride;

public class SharedReturn extends GhidraScript {
    @Override
    public void run() throws Exception {
        var entry = currentProgram.getMinAddress();
        if (getScriptArgs().length > 0) {
            println("SharedReturn: override " + getInstructionAt(entry).getFlowOverride());
            return;
        }
        disassemble(entry);
        getInstructionAt(entry).setFlowOverride(FlowOverride.CALL_RETURN);
        createFunction(entry.add(8), "inner");
    }
}
