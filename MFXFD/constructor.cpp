#include <chrono>
#include "ghidra.h"
#include "ui.h"
static void le(std::ofstream& f, uint32_t v, int n) { while (n--) { f.put((char)v); v >>= 8; } }

// Addresses of the routines, for Ghidra to name.
static void writeFunctions(const Mfx& m, const fs::path& out) {
    auto jumps = jumpTables(m);
    std::ofstream list(out / "functions.txt");
    list << std::hex;
    for (auto& e : m.rva) list << m.base + e.second << " " << e.first << "\n";
    const char* prefix[] = {"Cnd", "Act", "Exp"};
    for (int k = 0; k < 3; k++)
        for (size_t i = 0; i < jumps[k].size(); i++) list << std::hex << jumps[k][i] << " " << prefix[k] << std::dec << i << "\n";
}

static void dump(const Mfx& m, const fs::path& in, const fs::path& out, const fs::path& exeDir) {
    fs::create_directories(out / "resources");
    std::ofstream strings(out / "strings.txt"), exps(out / "exports.txt"), ext(out / "Ext.cpp");
    for (auto& s : m.str) strings << s.first << "\t" << s.second << "\n";
    for (auto& e : m.exports) exps << e << "\n";
    for (auto& r : m.res) {                     // icons, bitmaps, menus, dialogs
        bool bmp = r.type == 2 && r.size > 40;
        std::ofstream f(out / "resources" / (std::to_string(r.type) + "_" + std::to_string(r.id) +
                        (bmp ? ".bmp" : ".bin")), std::ios::binary);
        if (bmp) {  // add the file header resources omit
            uint32_t hdr = m.u32(r.off), bits = m.u16(r.off + 14), used = m.u32(r.off + 32);
            if (!used && bits <= 8) used = 1u << bits;
            f << "BM"; le(f, r.size + 14, 4); le(f, 0, 4); le(f, 14 + hdr + used * 4, 4);
        }
        f.write((const char*)m.d.data() + r.off, r.size);
    }
    ext << "// Skeleton: numbering and names come from the .mfx. Bodies must be written.\n#include \"common.h\"\n";
    auto jumps = jumpTables(m);
    bool named = m.tables.size() == 3;
    std::cout << "Resources: " << m.res.size() << ", strings: " << m.str.size() << "\n";
    for (int k = 0; k < 3; k++) {
        size_t count = std::max(jumps[k].size(), named ? m.tables[k].size() : size_t(0));
        for (size_t i = 0; i < count; i++) {
            ext << "\n// " << KIND[k] << " " << i;
            if (named && i < m.tables[k].size()) {
                ext << ": " << m.label(m.tables[k][i]) << " (param types:";
                for (int t : m.tables[k][i].types) ext << " " << t;
                ext << ")";
            }
            ext << "\n";
            if (k == 0) ext << "long WINAPI DLLExport Cnd" << i << "(LPRDATA rd, long p1, long p2) { return 0; }\n";
            if (k == 1) ext << "short WINAPI DLLExport Act" << i << "(LPRDATA rd, long p1, long p2) { return 0; }\n";
            if (k == 2) ext << "long WINAPI DLLExport Exp" << i << "(LPRDATA rd, long p1) { return 0; }\n";
        }
        std::cout << KIND[k] << "s: " << count << "\n";
    }
    if (jumps[0].empty() && jumps[1].empty() && jumps[2].empty() && m.rva.count("GetRunObjectInfos"))
        std::cout << "No tables stored in the file (they are built when it loads): run MFX Recover.\n";
    writeFunctions(m, out);
    fs::path known = exeDir / "known" / in.stem();
    if (fs::exists(known)) {  // hand-written ports shipped with the tool
        fs::copy(known, out / "known", fs::copy_options::recursive | fs::copy_options::overwrite_existing);
        std::cout << "Added the existing port in the known folder.\n";
    }
    std::cout << "Saved to " << fs::absolute(out).string() << "\n";
}

// Runs recover.py, which loads the extension in an emulator and writes the project.
static void recover(const fs::path& in, const fs::path& out, const fs::path& exeDir) {
    fs::path script = exeDir / "recover.py";
    if (!fs::exists(script)) { std::cout << "recover.py is not next to the exe.\n"; return; }
#ifdef _WIN32
    std::string python = std::system("py -3 -c \"\" >nul 2>&1") == 0 ? "py -3" : "python";
#else
    std::string python = "python3";
#endif
    fs::create_directories(out);
    std::error_code ec;
    fs::remove(out / "names.txt", ec);
    std::string cmd = python + " " + q(script) + " " + q(fs::absolute(in)) + " " + q(fs::absolute(out));
#ifdef _WIN32
    cmd = "\"" + cmd + "\""; // outer quotes are needed by cmd.exe
#endif
    std::cout << std::flush;
    if (std::system(cmd.c_str()) != 0)
        std::cout << "Recover needs Python 3 and: pip install unicorn pefile capstone\n";
}

int main(int argc, char** argv) {
    enableColour();
    fs::path exeDir = fs::absolute(argv[0]).parent_path();
    std::string dropped = argc > 1 ? argv[1] : "";  // a file or folder dragged onto the exe
    for (;;) {
        fs::path in = dropped;
        int reader = 0;  // Auto-Detect, MFX, Source Folder
        dropped.clear();
        if (in.empty()) {
            auto choice = menu("Select a file-reader.", {"Auto-Detect", "MFX", "Source Folder"}, false);
            if (choice.empty()) break;
            reader = choice[0];
            screen();
            in = ask("File Path: ");
            if (in.empty()) continue;
        }
        auto start = std::chrono::steady_clock::now();
        std::error_code ec;
        bool folder = reader == 2 || (reader == 0 && fs::is_directory(in, ec));
        Mfx m;
        if (folder ? !fs::is_directory(in, ec) : !(fs::is_regular_file(in, ec) && m.load(in))) {
            screen();
            std::cout << (folder ? "Not a folder: " : "Not a readable 32-bit .mfx: ") << in.string()
                      << "\n\nPress any key to continue.";
            readKey();
            continue;
        }
        std::chrono::duration<double> took = std::chrono::steady_clock::now() - start;
        std::string head = "Reading finished in " + std::to_string(took.count()) + " seconds\x1b[K\nSelect a task.";
        std::vector<std::string> tasks = folder ? std::vector<std::string>{"Quit", "MFX Builder"}
                                                : std::vector<std::string>{"Quit", "MFX Dumper", "MFX Recover (names + project)",
                                                                           "Ghidra Decompiler"};
        for (;;) {
            auto chosen = menu(head, tasks, true);
            if (chosen.empty()) break;  // back to the file-readers
            screen();
            for (int t : chosen) {
                if (t == 0) { std::cout << "\x1b[0m"; return 0; }
                try {
                    fs::path out = fs::path("Dumps") / in.stem();
                    if (folder) buildFolder(in);
                    else if (t == 1) { fs::create_directories(out / "resources"); dump(m, in, out, exeDir); }
                    else if (t == 2) recover(in, out, exeDir);
                    else {
                        fs::create_directories(out);
                        if (fs::exists(out / "names.txt"))  // recovered names are better than the plain ones
                            fs::copy_file(out / "names.txt", out / "functions.txt", fs::copy_options::overwrite_existing);
                        else writeFunctions(m, out);
                        decompile(fs::absolute(in), fs::absolute(out));
                    }
                } catch (const std::exception& e) { std::cout << "Failed: " << e.what() << "\n"; }
                std::cout << "\n";
            }
            std::cout << "Press any key to continue.";
            readKey();
        }
    }
    std::cout << "\x1b[0m\n";
}
