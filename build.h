// Builds a source folder (with its Clickteam SDK files) into a 32-bit .mfx.
#pragma once
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <set>
#include "mfx.h"
inline std::string vcvars() {
    const char* pf = std::getenv("ProgramFiles(x86)"); if (!pf) return "";
    std::string w = std::string(pf) + "\\Microsoft Visual Studio\\Installer\\vswhere.exe";
    if (!fs::exists(w)) return "";
    std::string cmd = "\"\"" + w + "\" -latest -products * -find VC\\Auxiliary\\Build\\vcvars32.bat\"";
#ifdef _WIN32
    FILE* p = _popen(cmd.c_str(), "r");
#else
    FILE* p = popen(cmd.c_str(), "r");
#endif
    char b[1024] = {}; if (!p || !std::fgets(b, sizeof b, p)) return "";
    std::string s = b; while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
inline std::string q(const fs::path& p) { return "\"" + p.string() + "\""; }

inline int buildFolder(const fs::path& in) {
    fs::path src = fs::canonical(in), out = fs::absolute("Dumps") / (src.filename().string() + "_build");
    fs::path proj, def; std::vector<fs::path> cpp, rc, lib; std::set<fs::path> inc{src};
    for (auto& e : fs::recursive_directory_iterator(src)) {
        if (!e.is_regular_file() || e.path().string().rfind(out.string(), 0) == 0) continue;
        std::string x = e.path().extension().string();
        std::transform(x.begin(), x.end(), x.begin(), [](unsigned char c) { return (char)std::tolower(c); });
        if (x == ".vcxproj" && proj.empty()) proj = e.path();
        if (x == ".cpp" || x == ".c") cpp.push_back(e.path());
        if (x == ".rc") rc.push_back(e.path());
        if (x == ".def") def = e.path();
        if (x == ".lib") lib.push_back(e.path());
        if (x == ".h") inc.insert(e.path().parent_path());
    }
    if (proj.empty() && (cpp.empty() || def.empty())) {
        std::cout << "Need a .vcxproj, or .cpp files plus the SDK's .def file.\n"; return 1;
    }
    std::string name = (proj.empty() ? src : proj).stem().string(), config = "Release";
    if (!proj.empty()) { std::string c = ask("Configuration (Enter = Release): "); if (!c.empty()) config = c; }
    fs::create_directories(out);
    fs::path mfx = out / (name + ".mfx"), bat = out / "build_mfx.bat";
    fs::remove(mfx);
    std::string vc = vcvars();
    std::ofstream f(bat);
    f << "@echo off\ncall \"" << vc << "\" || exit /b 1\ncd /d " << q(out) << "\n";
    if (!proj.empty()) {
        f << "msbuild " << q(proj) << " /p:Configuration=\"" << config << "\" /p:Platform=Win32 /p:TargetExt=.mfx"
          << " /p:TargetName=\"" << name << "\" /p:OutDir=\"" << out.generic_string() << "/\"\n";
    } else {
        std::string res;
        for (size_t i = 0; i < rc.size(); i++) {
            std::string r = "r" + std::to_string(i) + ".res";
            f << "rc /nologo";
            for (auto& d : inc) f << " /i " << q(d);
            f << " /fo " << r << " " << q(rc[i]) << " || exit /b 1\n";
            res += " " + r;
        }
        f << "cl /nologo /LD /MT /O2 /EHsc /DWIN32 /D_WINDOWS /D_USRDLL";
        for (auto& d : inc) f << " /I " << q(d);
        for (auto& c : cpp) f << " " << q(c);
        for (auto& l : lib) f << " " << q(l);
        f << res << " user32.lib gdi32.lib comdlg32.lib advapi32.lib shell32.lib comctl32.lib ole32.lib wininet.lib"
          << " /Fe:" << q(mfx) << " /link /DEF:" << q(def) << "\n";
    }
    f.close();
    if (vc.empty()) { std::cout << "Visual Studio C++ tools not found. Script saved: " << bat.string() << "\n"; return 1; }
    if (std::system(q(bat).c_str()) != 0 || !fs::exists(mfx)) { std::cout << "Build failed; see messages above.\n"; return 1; }
    std::cout << "Built " << mfx.string() << "\n";
    return 0;
}
