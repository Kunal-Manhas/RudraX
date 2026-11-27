// Export bounded passive analysis evidence from stock Ghidra headless.
// @category RudraX

import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ExportAnalysis extends GhidraScript {
    private String label(Object value, int maximum) {
        String text = value.toString();
        return text.substring(0, Math.min(text.length(), maximum));
    }

    private Map<String, Object> functionSummary(Function function) throws Exception {
        var instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
        Map<String, Integer> mnemonics = new HashMap<>();
        int sampled = 0, branches = 0, conditional = 0, calls = 0, exits = 0;
        while (sampled < 256 && instructions.hasNext()) {
            monitor.checkCancelled();
            var instruction = instructions.next();
            mnemonics.merge(label(instruction.getMnemonicString(), 32), 1, Integer::sum);
            var flow = instruction.getFlowType();
            if (flow.isJump()) branches++;
            if (flow.isConditional()) conditional++;
            if (flow.isCall()) calls++;
            if (flow.isTerminal()) exits++;
            sampled++;
        }
        var refs = currentProgram.getReferenceManager().getReferencesTo(function.getEntryPoint());
        int references = 0;
        while (references < 128 && refs.hasNext()) {
            refs.next();
            references++;
        }
        var frequent = mnemonics.entrySet().stream()
            .sorted(Map.Entry.<String, Integer>comparingByValue(Comparator.reverseOrder())
                .thenComparing(Map.Entry.comparingByKey()))
            .limit(8).map(entry -> List.of(entry.getKey(), entry.getValue())).toList();
        return new LinkedHashMap<>(Map.of(
            "name", label(function.getName(), 160), "entry_point", function.getEntryPoint().toString(),
            "is_thunk", function.isThunk(), "is_external", function.isExternal(),
            "instruction_count_sampled", sampled, "mnemonics", frequent,
            "control_flow", Map.of("branches", branches, "conditional", conditional,
                                    "calls", calls, "returns_or_stops", exits),
            "incoming_references_sampled", references));
    }

    private List<Map<String, Object>> functionRows() throws Exception {
        var functions = currentProgram.getFunctionManager().getFunctions(true);
        var rows = new ArrayList<Map<String, Object>>();
        var decompiler = new DecompInterface();
        try {
            boolean ready = decompiler.openProgram(currentProgram);
            int attempts = 0;
            while (rows.size() < 48 && functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                var row = functionSummary(function);
                if (ready && attempts < 4 && !function.isThunk() && !function.isExternal()) {
                    attempts++;
                    var result = decompiler.decompileFunction(function, 2, monitor);
                    var code = result.decompileCompleted() ? result.getDecompiledFunction() : null;
                    row.put("decompilation", code == null ? Map.of("status", "unavailable") :
                        Map.of("status", "completed", "lines_sampled",
                            label(code.getC(), 16384).lines().count()));
                }
                rows.add(row);
            }
        }
        finally {
            decompiler.dispose();
        }
        return rows;
    }

    private Map<String, String> symbolRow(Symbol symbol) {
        return Map.of("name", label(symbol.getName(), 160), "address", symbol.getAddress().toString());
    }

    @Override
    public void run() throws Exception {
        var symbols = currentProgram.getSymbolTable();
        var importRows = new ArrayList<Map<String, String>>();
        var external = symbols.getExternalSymbols();
        while (importRows.size() < 64 && external.hasNext()) {
            monitor.checkCancelled();
            importRows.add(symbolRow(external.next()));
        }
        var exportRows = new ArrayList<Map<String, String>>();
        var entries = symbols.getExternalEntryPointIterator();
        for (int scanned = 0; scanned < 64 && entries.hasNext(); scanned++) {
            monitor.checkCancelled();
            var symbol = symbols.getPrimarySymbol(entries.next());
            if (symbol != null) exportRows.add(symbolRow(symbol));
        }
        var strings = new ArrayList<Map<String, String>>();
        var listing = currentProgram.getListing().getDefinedData(true);
        for (int scanned = 0; scanned < 1024 && strings.size() < 48 && listing.hasNext(); scanned++) {
            monitor.checkCancelled();
            var entry = listing.next();
            if (entry.hasStringValue() && entry.getValue() != null) {
                strings.add(Map.of("address", entry.getAddress().toString(), "value", label(entry.getValue(), 160)));
            }
        }
        var language = currentProgram.getLanguage();
        var evidence = Map.of(
            "schema_version", 1, "program_name", label(currentProgram.getName(), 160),
            "executable_format", label(currentProgram.getExecutableFormat(), 160),
            "language", currentProgram.getLanguageID().toString(),
            "architecture", Map.of("processor", language.getProcessor().toString(),
                                    "bits", currentProgram.getDefaultPointerSize() * 8,
                                    "endian", language.isBigEndian() ? "big" : "little"),
            "functions", functionRows(), "imports", importRows, "exports", exportRows, "strings", strings,
            "coverage", "bounded_static");
        try (var output = Files.newBufferedWriter(Path.of(System.getenv("GHIDRA_EXPORT_PATH")))) {
            new Gson().toJson(evidence, output);
        }
    }
}
