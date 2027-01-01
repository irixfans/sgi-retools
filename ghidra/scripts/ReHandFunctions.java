// Create functions with exactly the bodies a curator gave, so analysis cannot merge or split them.
// Arguments: LIST.json [restore]
// LIST.json is an array of {"entry": "0x...", "end": "0x...", "name": "..."}: Ghidra addresses, end
// exclusive. Run as a pre-script, it makes each function (disassembling its body first). Run again as a
// post-script with "restore", it checks every body after analysis, puts back any that moved, and drops and
// reports any automatic function that overlaps one, and makes a jump to another function a tail call. The report
// line is
//   ReHandFunctions: N functions, M restored, K dropped
// A function Ghidra refuses to create is reported and the rest are still set.
// @category RE
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class ReHandFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] a = getScriptArgs();
        boolean restore = a.length > 1 && a[1].equals("restore");
        JsonArray list = JsonParser.parseString(Files.readString(Paths.get(a[0]), StandardCharsets.UTF_8)).getAsJsonArray();
        Set<Address> curated = new HashSet<>();
        int restored = 0, dropped = 0, failed = 0;
        for (JsonElement element : list) {
            JsonObject item = element.getAsJsonObject();
            Address entry = toAddr(Long.parseUnsignedLong(item.get("entry").getAsString().substring(2), 16));
            Address last = toAddr(Long.parseUnsignedLong(item.get("end").getAsString().substring(2), 16) - 1);
            String name = item.get("name").getAsString();
            curated.add(entry);
            AddressSet body = new AddressSet(entry, last);
            Function now = getFunctionAt(entry);
            if (restore && now != null && now.getBody().equals(body)) {
                // Analysis may have made this one itself, under a default name.
                if (now.getSymbol().getSource() == SourceType.DEFAULT) now.setName(name, SourceType.USER_DEFINED);
                continue;
            }
            if (!restore) {
                // Analysis may have typed data where the body starts; a function cannot go there.
                for (Data d : currentProgram.getListing().getDefinedData(body, true)) clearListing(d.getMinAddress(), d.getMaxAddress());
                new DisassembleCommand(body, null, true).applyTo(currentProgram, monitor);
            }
            List<Function> overlapping = new ArrayList<>();
            currentProgram.getFunctionManager().getFunctionsOverlapping(body).forEachRemaining(overlapping::add);
            Function containing = getFunctionContaining(entry);
            if (containing != null && !overlapping.contains(containing)) overlapping.add(containing);
            for (Function f : overlapping) {
                if (f.getEntryPoint().equals(entry) && f.getBody().equals(body)) continue;
                if (restore && !f.getEntryPoint().equals(entry)) {
                    println("ReHandFunctions: dropped " + f.getName() + " at " + f.getEntryPoint() + ", it overlaps " + name);
                    dropped++;
                }
                // Ghidra removes a function's thunks with it, and a curated routine may be one.
                Address[] thunks = f.getFunctionThunkAddresses(false);
                if (thunks != null) for (Address thunk : thunks) getFunctionAt(thunk).setThunkedFunction(null);
                currentProgram.getFunctionManager().removeFunction(f.getEntryPoint());
            }
            try {
                currentProgram.getFunctionManager().createFunction(name, entry, body, SourceType.USER_DEFINED);
            } catch (Exception e) {
                println("ReHandFunctions: failed " + name + " at " + entry + ": " + e.getMessage());
                failed++;
                continue;
            }
            if (restore) {
                println("ReHandFunctions: restored " + name + " at " + entry);
                restored++;
            }
        }
        if (restore) jumpsStayJumps(curated);
        println("ReHandFunctions: " + list.size() + " functions, " + restored + " restored, " + dropped + " dropped"
            + (failed > 0 ? ", " + failed + " failed" : ""));
    }

    // Analysis makes a function at the target of a jump and overrides the jump as a tail call. Only a routine,
    // curated or called by something, is a tail call; follow a jump to anything else.
    private void jumpsStayJumps(Set<Address> curated) {
        for (Instruction i : currentProgram.getListing().getInstructions(true)) {
            Address[] flows = i.getFlows();
            if (flows.length != 1) continue;
            Function target = getFunctionAt(flows[0]);
            boolean routine = target != null && (curated.contains(flows[0]) || called(flows[0]));
            if (i.getFlowOverride() == FlowOverride.CALL_RETURN) {
                if (!routine) i.setFlowOverride(FlowOverride.NONE);
                continue;
            }
            FlowType flow = i.getFlowType();
            if (i.getFlowOverride() != FlowOverride.NONE || !flow.isJump() || flow.isConditional() || flow.isComputed()) continue;
            Function from = getFunctionContaining(i.getAddress());
            if (routine && from != null && !target.equals(from)) i.setFlowOverride(FlowOverride.CALL_RETURN);
        }
    }

    private boolean called(Address entry) {
        if (getFunctionAt(entry) == null) return false;
        for (Reference r : getReferencesTo(entry)) {
            Instruction from = getInstructionAt(r.getFromAddress());
            // the instruction's own flow, since an overridden jump counts as a call too
            if (from != null && from.getPrototype().getFlowType(from.getInstructionContext()).isCall()) return true;
        }
        return false;
    }
}
