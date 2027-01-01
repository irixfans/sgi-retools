// As the shared-return analysis leaves a jump: a function at the target and the jump overridden as a tail call.
// The arguments are offsets, JUMP TARGET [THUNK], THUNK being a function that becomes a thunk of the target's.
// With "check" and a JUMP, report what is left of the override, and the functions.
// @category SGI
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FlowOverride;

public class SharedReturn extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        var start = currentProgram.getMinAddress();
        if (a[0].equals("check")) {
            println("SharedReturn: override " + getInstructionAt(start.add(Long.decode(a[1]))).getFlowOverride());
            for (var f : currentProgram.getFunctionManager().getFunctions(true)) println("SharedReturn: function " + f);
            return;
        }
        var jump = start.add(Long.decode(a[0]));
        disassemble(jump);
        getInstructionAt(jump).setFlowOverride(FlowOverride.CALL_RETURN);
        var target = createFunction(start.add(Long.decode(a[1])), null);
        if (a.length > 2) getFunctionAt(start.add(Long.decode(a[2]))).setThunkedFunction(target);
    }
}
