// Finds the routine addresses, then lets Ghidra (headless) decompile the .mfx.
#pragma once
#include <algorithm>
#include <array>
#include "build.h"

// GetRunObjectInfos stores the condition, action and expression jump tables at offsets 0, 4, 8.
inline std::array<std::vector<uint32_t>, 3> jumpTables(const Mfx& m) {
    std::array<std::vector<uint32_t>, 3> j;
    auto it = m.rva.find("GetRunObjectInfos"); if (it == m.rva.end()) return j;
    size_t p = m.off(it->second);
    for (size_t i = p; i + 8 < m.d.size() && i < p + 160; i++) {
        if (m.d[i] != 0xC7) continue;                       // mov dword [reg+disp], imm32
        int mod = m.d[i + 1], disp = 0; size_t imm = i + 2;
        if ((mod & 0xF8) == 0x40 && mod != 0x44) { disp = m.d[i + 2]; imm = i + 3; }
        else if (mod > 7 || mod == 4 || mod == 5) continue;
        if (disp > 8 || disp % 4 || !j[disp / 4].empty()) continue;
        for (size_t t = m.off(m.u32(imm) - m.base); t + 4 <= m.d.size() && m.code(m.u32(t)); t += 4)
            j[disp / 4].push_back(m.u32(t));
    }
    return j;
}

static const char* SCRIPT = R"JAVA(
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.PrintWriter;
import java.nio.file.*;
import java.util.*;

public class MfxDecompile extends GhidraScript {
    // Exports by the SDK source file they live in (the same lists as recover.py).
    private static final List<String> RUNTIME = Arrays.asList(("CreateRunObject DestroyRunObject HandleRunObject "
        + "DisplayRunObject PauseRunObject ContinueRunObject GetRunObjectDataSize GetRunObjectSurface "
        + "GetRunObjectCollisionMask SaveRunObject LoadRunObject WindowProc StartApp EndApp StartFrame EndFrame "
        + "GetDebugTree GetDebugItem EditDebugItem GetRunObjectFont SetRunObjectFont GetRunObjectTextColor "
        + "SetRunObjectTextColor").split(" "));
    private static final List<String> GENERAL = Arrays.asList(("Initialize Free GetInfos GetObjInfos LoadObject "
        + "UnloadObject GetDependencies GetRegID UsesFile CreateFromFile GetFilters GetHelpFileName").split(" "));
    private final Set<Function> named = new LinkedHashSet<>();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int runDataSize = 0x800;
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            String[] p = line.trim().split(" ");
            if (p.length < 2) continue;
            if (p[0].equals("rundata")) { runDataSize = Integer.parseInt(p[1]); continue; }
            Address a = toAddr(Long.parseLong(p[0], 16));
            Function f = getFunctionAt(a);
            if (f == null) { disassemble(a); f = createFunction(a, p[1]); }
            if (f == null) continue;
            try { f.setName(p[1], SourceType.USER_DEFINED); }
            catch (Exception e) { println("Could not name " + p[1] + ": " + e.getMessage()); }
            named.add(f);
        }
        try { addTypes(runDataSize); }
        catch (Exception e) { println("Types not applied: " + e.getMessage()); }

        Set<Function> own = ownFunctions();
        Map<String, StringBuilder> parts = new TreeMap<>();
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(args[1], "UTF-8")) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                String text = "// " + f.getName() + " @ " + f.getEntryPoint() + "\n"
                    + (r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// failed: " + r.getErrorMessage()) + "\n";
                out.print(text);
                String file = !own.contains(f) ? "Other" : isUnnamed(f) ? "Internal" : role(f.getName());
                parts.computeIfAbsent(file, k -> new StringBuilder()).append(text);
            }
        }
        d.dispose();

        Path folder = Paths.get(args[1]).toAbsolutePath().getParent().resolve("project").resolve("pseudocode");
        Files.createDirectories(folder);
        for (Map.Entry<String, StringBuilder> e : parts.entrySet())
            Files.write(folder.resolve(e.getKey() + ".c"), e.getValue().toString().getBytes("UTF-8"));
    }

    private static boolean isUnnamed(Function f) {
        return f.getName().startsWith("FUN_") || f.getName().startsWith("thunk_FUN_");
    }

    private static String role(String name) {
        if (RUNTIME.contains(name) || name.matches("(Cnd|Act|Exp)\\d+(_.*)?")) return "Runtime";
        return GENERAL.contains(name) ? "General" : "Edittime";
    }

    // The extension's own code: what the exports and routines call or point at. Functions Ghidra
    // recognised from the compiler's libraries keep their library names and are not followed.
    private Set<Function> ownFunctions() throws Exception {
        Set<Function> own = new HashSet<>();
        Deque<Function> todo = new ArrayDeque<>(named);
        ReferenceManager refs = currentProgram.getReferenceManager();
        while (!todo.isEmpty() && !monitor.isCancelled()) {
            Function f = todo.pop();
            if (!own.add(f)) continue;
            Set<Function> next = new HashSet<>(f.getCalledFunctions(monitor));
            AddressIterator sources = refs.getReferenceSourceIterator(f.getBody(), true);
            while (sources.hasNext())
                for (Reference r : refs.getReferencesFrom(sources.next())) {
                    Function g = getFunctionAt(r.getToAddress());
                    if (g != null) next.add(g);
                }
            for (Function g : next)
                if (!g.isExternal() && (isUnnamed(g) || named.contains(g))) todo.push(g);
        }
        return own;
    }

    // Names the arguments of the functions Fusion calls, whose shapes the SDK fixes.
    private void addTypes(int runDataSize) throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        DataTypeConflictHandler replace = DataTypeConflictHandler.REPLACE_HANDLER;
        DataType rd = new PointerDataType(dtm.addDataType(new StructureDataType("RUNDATA", runDataSize), replace));
        DataType any = new PointerDataType(VoidDataType.dataType);
        DataType text = new PointerDataType(CharDataType.dataType);
        DataType i16 = ShortDataType.dataType, i32 = IntegerDataType.dataType;
        DataType u16 = UnsignedShortDataType.dataType, u32 = UnsignedIntegerDataType.dataType;

        StructureDataType s = new StructureDataType("kpxRunInfos", 0x24);
        Object[][] fields = {
            {0x00, any, "conditions"}, {0x04, any, "actions"}, {0x08, any, "expressions"},
            {0x0C, u16, "numOfConditions"}, {0x0E, u16, "numOfActions"}, {0x10, u16, "numOfExpressions"},
            {0x12, u16, "editDataSize"}, {0x14, u32, "editFlags"}, {0x18, ByteDataType.dataType, "windowProcPriority"},
            {0x1A, u16, "editPrefs"}, {0x1C, u32, "identifier"}, {0x20, u16, "version"}};
        for (Object[] field : fields) {
            DataType t = (DataType) field[1];
            int size = t == any ? 4 : t.getLength();
            s.replaceAtOffset((Integer) field[0], t, size, (String) field[2], null);
        }
        DataType infos = new PointerDataType(dtm.addDataType(s, replace));

        for (Function f : named) {
            String n = f.getName();
            if (n.matches("Cnd\\d+(_.*)?")) sign(f, i32, "rd", rd, "param1", i32, "param2", i32);
            else if (n.matches("Act\\d+(_.*)?")) sign(f, i16, "rd", rd, "param1", i32, "param2", i32);
            else if (n.matches("Exp\\d+(_.*)?")) sign(f, i32, "rd", rd, "param1", i32);
            else if (n.equals("HandleRunObject") || n.equals("DisplayRunObject")
                     || n.equals("PauseRunObject") || n.equals("ContinueRunObject")) sign(f, i16, "rd", rd);
            else if (n.equals("DestroyRunObject")) sign(f, i16, "rd", rd, "fast", i32);
            else if (n.equals("CreateRunObject")) sign(f, i16, "rd", rd, "editData", any, "createInfo", any);
            else if (n.equals("GetRunObjectInfos")) sign(f, i16, "mV", any, "infos", infos);
            else if (n.matches("Get(Condition|Action|Expression)Infos")) sign(f, any, "mV", any, "code", i16);
            else if (n.matches("Get(Condition|Action|Expression)String"))
                sign(f, VoidDataType.dataType, "mV", any, "code", i16, "out", text, "room", i16);
        }
    }

    private void sign(Function f, DataType result, Object... params) {
        try {
            List<Variable> list = new ArrayList<>();
            for (int i = 0; i < params.length; i += 2)
                list.add(new ParameterImpl((String) params[i], (DataType) params[i + 1], currentProgram));
            f.updateFunction("__stdcall", new ReturnParameterImpl(result, currentProgram), list,
                Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED);
        } catch (Exception e) {
            println("Could not type " + f.getName() + ": " + e.getMessage());
        }
    }
}
)JAVA";

inline void decompile(const fs::path& mfx, const fs::path& out) {
    const char* env = std::getenv("GHIDRA_HOME");
    std::string home = env ? env : ask("Ghidra folder, to decompile (Enter to skip): ");
    if (home.empty()) return;
    fs::path tool = fs::path(home) / "support" / "analyzeHeadless.bat", c = out / "decompiled.c";
    if (!fs::exists(tool)) { std::cout << "analyzeHeadless.bat not found there.\n"; return; }
    std::ofstream(out / "MfxDecompile.java") << SCRIPT;
    fs::remove(c);
    std::string cmd = q(tool) + " " + q(out) + " mfx -import " + q(mfx) + " -overwrite -deleteProject -log " + q(out / "ghidra.log") + " -scriptPath " + q(out) +
                      " -postScript MfxDecompile.java " + q(out / "functions.txt") + " " + q(c);
    std::system(("\"" + cmd + "\"").c_str());  // outer quotes are needed by cmd.exe
    if (fs::exists(out / "project" / "pseudocode")) std::cout << "Sorted by role into project/pseudocode\n";
    std::cout << (fs::exists(c) ? "Decompiled to decompiled.c\n" : "Ghidra did not produce output; see above.\n");
}
