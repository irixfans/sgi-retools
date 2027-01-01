// The label analysis puts on address 0 for a gp of 0, and a function at the image's start.
// @category SGI
import ghidra.app.script.GhidraScript;

public class LabelZero extends GhidraScript {
    @Override
    public void run() throws Exception {
        disassemble(currentProgram.getMinAddress());
        createFunction(currentProgram.getMinAddress(), "store");
        createLabel(toAddr(0), "_gp_1", true);
    }
}
