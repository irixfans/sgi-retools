// Disassemble and make a function at the program's first address.
// @category SGI
import ghidra.app.script.GhidraScript;

public class MakeFunction extends GhidraScript {
    @Override
    public void run() throws Exception {
        disassemble(currentProgram.getMinAddress());
        createFunction(currentProgram.getMinAddress(), "dispatch");
    }
}
