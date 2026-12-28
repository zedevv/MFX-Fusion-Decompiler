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
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.io.PrintWriter;
import java.nio.file.*;

public class MfxDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            String[] p = line.split(" ");
            Address a = toAddr(Long.parseLong(p[0], 16));
            Function f = getFunctionAt(a);
            if (f == null) { disassemble(a); f = createFunction(a, p[1]); }
            if (f != null) f.setName(p[1], SourceType.USER_DEFINED);
        }
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(args[1], "UTF-8")) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                out.println("// " + f.getName() + " @ " + f.getEntryPoint());
                out.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// failed: " + r.getErrorMessage());
            }
        }
        d.dispose();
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
    std::system(("\"" + cmd + "\"").c_str());           // outer quotes are needed by cmd.exe
    std::cout << (fs::exists(c) ? "Decompiled to decompiled.c\n" : "Ghidra did not produce output; see above.\n");
}
