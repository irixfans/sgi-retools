/* Change the calling convention of functions, and the type of a parameter, before the decompile.
 *
 * Some code does not use the convention its debug information declares: a driver that passes its
 * context in ECX is described as __cdecl, so the decompile shows the context as a stack argument of
 * an unrelated type and no field names appear. This post-script reads a rule file, one rule per line:
 *
 *   callconv CONVENTION GLOB      set the calling convention of every function named GLOB
 *   param GLOB INDEX TYPE         set the type of parameter INDEX (from 0) of each such function
 *   return GLOB TYPE              set the return type of each such function
 *   pair GLOB                     MIPS o32: each such function returns 64 bits in v0:v1
 *
 * GLOB is a function name with * as the wildcard, or @0xADDR for one function. CONVENTION is a
 * convention of the program's compiler spec, with or without its leading underscores and in either
 * case (fastcall, __fastcall). TYPE is a data type name as the Ghidra type parser reads it, such as
 * "__GLCOcontextRec *" or "unsigned int"; the type must already be in the program (a PDB puts its
 * types there). Rules apply in file order, so a callconv rule before a param rule gives the
 * parameter its new place first.
 *
 *   -postScript ReFunctionTypes.java RULES.tsv
 *
 * Fields are separated by a tab. Prints "ReFunctionTypes: ..." lines: one summary,
 * and one "FAILED" line for each rule that matched no function or could not be applied.
 *
 * Ghidra script, Apache-2.0 like Ghidra itself.
 *
 * @category RE
 */

import java.util.HashSet;
import java.util.Set;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.listing.ParameterImpl;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.data.DataTypeParser;

public class ReFunctionTypes extends GhidraScript {

	private static String bare(String convention) {
		return convention.replaceFirst("^_+", "").toLowerCase();
	}

	private List<Function> match(String glob) {
		List<Function> found = new ArrayList<>();
		if (glob.startsWith("@0x")) {
			Function f = getFunctionAt(toAddr(Long.decode(glob.substring(1))));
			if (f != null) {
				found.add(f);
			}
			return found;
		}
		StringBuilder regex = new StringBuilder();
		for (String part : glob.split("\\*", -1)) {
			if (regex.length() > 0) {
				regex.append(".*");
			}
			regex.append(Pattern.quote(part));
		}
		Pattern pattern = Pattern.compile(regex.toString());
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (pattern.matcher(f.getName()).matches()) {
				found.add(f);
			}
		}
		return found;
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new IllegalArgumentException("usage: ReFunctionTypes RULES.tsv");
		}
		DataTypeManager types = currentProgram.getDataTypeManager();
		DataTypeParser parser = new DataTypeParser(types, types, null,
			DataTypeParser.AllowedDataTypes.ALL);
		List<String> failed = new ArrayList<>();
		int convention = 0, typed = 0, returns = 0, rules = 0;
		// taken before any rule changes a signature: nobody declared these, so the decompiler may see more
		Set<Function> inferred = new HashSet<>();
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			SourceType source = function.getSignatureSource();
			if (source == SourceType.DEFAULT || source == SourceType.ANALYSIS) {
				inferred.add(function);
			}
		}
		for (String line : Files.readAllLines(Paths.get(args[0]))) {
			if (line.isBlank() || line.startsWith("#")) {
				continue;
			}
			rules++;
			String[] f = line.split("\t");
			if (!(f[0].equals("callconv") && f.length == 3) && !(f[0].equals("param") && f.length == 4)
					&& !(f[0].equals("return") && f.length == 3) && !(f[0].equals("pair") && f.length == 2)) {
				failed.add("not a rule: " + line.replace('\t', ' '));
				continue;
			}
			List<Function> functions = match(f[f[0].equals("callconv") ? 2 : 1]);
			if (functions.isEmpty()) {
				failed.add("no function matches " + line.replace('\t', ' '));
				continue;
			}
			if (f[0].equals("callconv")) {
				String name = null;
				for (PrototypeModel model : currentProgram.getCompilerSpec().getCallingConventions()) {
					if (bare(model.getName()).equals(bare(f[1]))) {
						name = model.getName();
					}
				}
				if (name == null) {
					failed.add("no calling convention " + f[1] + " in the compiler spec");
					continue;
				}
				for (Function function : functions) {
					if (!name.equals(function.getCallingConventionName())) {
						function.setCallingConvention(name);
						convention++;
					}
				}
			}
			else if (f[0].equals("pair")) {
				// The compiler spec has no register pair for a 64-bit result, so place it by hand.
				boolean known = currentProgram.getCompilerSpec().getCallingConvention("__wideresult") != null;
				for (Function function : functions) {
					if (known) {
						function.setCallingConvention("__wideresult");
					}
					function.setCustomVariableStorage(true);
					function.setReturn(UnsignedLongLongDataType.dataType, new VariableStorage(currentProgram,
						currentProgram.getRegister("v0_lo"), currentProgram.getRegister("v1_lo")),
						SourceType.USER_DEFINED);
					returns++;
				}
			}
			else {
				String spelled = f[f.length - 1];
				DataType type;
				try {
					type = parser.parse(spelled);
				}
				catch (Exception e) {
					failed.add("type " + spelled + ": " + e.getMessage());
					continue;
				}
				if (f[0].equals("return")) {
					for (Function function : functions) {
						function.setReturnType(type, SourceType.USER_DEFINED);
						returns++;
					}
					continue;
				}
				int index = Integer.parseInt(f[2]);
				for (Function function : functions) {
					while (inferred.contains(function) && function.getParameterCount() <= index) {
						function.addParameter(new ParameterImpl(null, Undefined4DataType.dataType, currentProgram),
							SourceType.USER_DEFINED);
					}
					Parameter parameter = function.getParameter(index);
					if (parameter == null) {
						failed.add(function.getName() + " has no parameter " + index);
						continue;
					}
					parameter.setDataType(type, SourceType.USER_DEFINED);
					typed++;
				}
			}
		}
		for (String message : failed) {
			println("ReFunctionTypes: FAILED " + message);
		}
		println(String.format("ReFunctionTypes: %d rules, %d calling conventions changed, "
			+ "%d parameters typed, %d return types set, %d failed", rules, convention, typed, returns,
			failed.size()));
	}
}
