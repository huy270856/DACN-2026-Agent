// Export per-function static facts from a stripped PE. Never executes the target.
// args: <output.json> <decompile timeout seconds>
// @category DACN.Task11C
import com.google.gson.*;
import ghidra.app.decompiler.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class ExportFunctions extends HeadlessScript {
    private static String va(Address a) { return "0x" + Long.toHexString(a.getOffset()); }

    /** Name of the import behind a function, following thunks; null for a function of this program. */
    private static String apiName(Function f) {
        Function t = f.isThunk() ? f.getThunkedFunction(true) : f;
        return t.isExternal() ? t.getName() : null;
    }

    private static JsonArray array(Collection<String> values) {
        JsonArray out = new JsonArray();
        for (String v : values) out.add(v);
        return out;
    }

    /** A string Ghidra defined, or NUL-terminated printable text in read-only data that Ghidra left undefined (short literals). */
    private void addString(Set<String> out, Address a) {
        Data d = getDataContaining(a);
        if (d != null && d.isPointer()) return;
        if (d != null) {
            StringDataInstance s = StringDataInstance.getStringDataInstance(d);
            if (s != StringDataInstance.NULL_INSTANCE && s.getStringValue() != null) {
                int skip = (int) a.subtract(d.getAddress());      // tail-merged literals start inside a longer one
                String v = s.getStringValue();
                int unit = 1;
                if (v.length() * 2 + 2 <= d.getLength()) unit = 2;
                out.add(skip / unit < v.length() ? v.substring(skip / unit) : v);
                return;
            }
        }
        MemoryBlock b = currentProgram.getMemory().getBlock(a);
        if (b == null || b.isWrite() || b.isExecute() || !b.isInitialized()) return;
        try {                                                         // an address table, not text
            if (currentProgram.getMemory().contains(a.getNewAddress(currentProgram.getMemory().getLong(a)))) return;
        } catch (Exception e) { /* end of block */ }
        for (int unit = 1; unit <= 2; unit++) {
            StringBuilder t = new StringBuilder();
            try {
                for (int i = 0; i < 2048; i++) {
                    int c = currentProgram.getMemory().getByte(a.add((long) i * unit)) & 0xFF;
                    if (unit == 2 && currentProgram.getMemory().getByte(a.add(i * 2L + 1)) != 0) { t.setLength(0); break; }
                    if (c == 0) break;
                    if (c != 9 && c != 10 && c != 13 && (c < 32 || c > 126)) { t.setLength(0); break; }
                    t.append((char) c);
                }
            } catch (Exception e) { t.setLength(0); }
            if (t.length() >= 2) { out.add(t.toString()); return; }
        }
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        int timeout = Integer.parseInt(args[1]);
        JsonObject result = new JsonObject();
        result.addProperty("schema", "task11c.functions/1");
        result.addProperty("ghidra_version", Application.getApplicationVersion());
        result.addProperty("binary_sha256", currentProgram.getExecutableSHA256());
        result.addProperty("image_base", va(currentProgram.getImageBase()));
        result.addProperty("analysis_timed_out", analysisTimeoutOccurred());
        result.addProperty("target_executed", false);

        // pointers stored in data whose target is an import: calls through the IAT appear as references to these
        Map<Address, String> slot = new HashMap<>();
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (Symbol s : currentProgram.getSymbolTable().getExternalSymbols())
            for (Reference r : rm.getReferencesTo(s.getAddress()))
                if (getInstructionAt(r.getFromAddress()) == null) slot.put(r.getFromAddress(), s.getName());

        DecompInterface di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.openProgram(currentProgram);
        JsonArray functions = new JsonArray();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (f.isThunk() || f.isExternal()) continue;
            Set<String> apis = new TreeSet<>(), strings = new LinkedHashSet<>(), callees = new TreeSet<>(), callers = new TreeSet<>();
            for (Instruction in : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                for (Reference r : in.getReferencesFrom()) {
                    Address to = r.getToAddress();
                    if (slot.containsKey(to)) { apis.add(slot.get(to)); continue; }
                    Function t = r.getReferenceType().isCall() || r.getReferenceType().isJump() || r.getReferenceType().isData()
                            ? getFunctionAt(to) : null;
                    if (t != null && !t.equals(f)) {
                        String api = apiName(t);
                        if (api != null) apis.add(api);
                        else callees.add(va((t.isThunk() ? t.getThunkedFunction(true) : t).getEntryPoint()));
                    } else if (to.isMemoryAddress()) addString(strings, to);
                }
            }
            Deque<Function> up = new ArrayDeque<>(List.of(f));
            Set<Function> seen = new HashSet<>();
            while (!up.isEmpty()) {           // references through thunks count as references to the real function
                Function g = up.pop();
                if (!seen.add(g)) continue;
                for (Reference r : rm.getReferencesTo(g.getEntryPoint())) {
                    Function c = getFunctionContaining(r.getFromAddress());
                    if (c == null) continue;
                    if (c.isThunk()) up.push(c);
                    else if (!c.equals(f)) callers.add(va(c.getEntryPoint()));
                }
            }
            DecompileResults dr = di.decompileFunction(f, timeout, monitor);
            JsonObject row = new JsonObject();
            row.addProperty("address", va(f.getEntryPoint()));
            row.addProperty("size", f.getBody().getNumAddresses());
            row.addProperty("decompiled", dr.decompileCompleted());
            row.addProperty("pseudocode", dr.decompileCompleted() ? dr.getDecompiledFunction().getC().replace("\r\n", "\n") : null);
            row.addProperty("decompile_error", dr.getErrorMessage());
            row.add("apis", array(apis));
            row.add("strings", array(strings));
            row.add("callers", array(callers));
            row.add("callees", array(callees));
            functions.add(row);
        }
        di.dispose();
        result.add("functions", functions);
        Files.writeString(Path.of(args[0]), new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().serializeNulls().create().toJson(result),
                          StandardCharsets.UTF_8);
        println("TASK11C_EXPORTED " + functions.size());
    }
}
