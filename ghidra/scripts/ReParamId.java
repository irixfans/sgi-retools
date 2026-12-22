// Turn on Ghidra's Decompiler Parameter ID analyzer, which is off by default.
// @category RE
import ghidra.app.script.GhidraScript;

public class ReParamId extends GhidraScript {
    @Override
    protected void run() throws Exception {
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "true");
    }
}
