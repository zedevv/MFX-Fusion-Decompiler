#include "ghidra.h"
#include "logo_green.h"
static void le(std::ofstream& f, uint32_t v, int n) { while (n--) { f.put((char)v); v >>= 8; } }

int main(int argc, char** argv) {
    enableColour();
    for (auto row : LOGO) std::cout << rgb(140, 235, 94) << row << "\n";
    std::cout << rgb(81, 218, 13) << "MFX Constructor\n\n";
    fs::path in = argc > 1 ? argv[1] : ask("Path to an .mfx or a source folder: ");
    if (fs::is_directory(in)) return buildFolder(in);
    Mfx m;
    if (!m.load(in)) { std::cout << "Not a readable 32-bit .mfx\n"; return 1; }
    fs::path out = fs::path("Dumps") / in.stem();
    fs::create_directories(out / "resources");
    std::ofstream strings(out / "strings.txt"), exps(out / "exports.txt"), ext(out / "Ext.cpp");
    for (auto& s : m.str) strings << s.first << "\t" << s.second << "\n";
    for (auto& e : m.exports) exps << e << "\n";
    for (auto& r : m.res) {                     // icons, bitmaps, menus, dialogs
        bool bmp = r.type == 2 && r.size > 40;
        std::ofstream f(out / "resources" / (std::to_string(r.type) + "_" + std::to_string(r.id) +
                        (bmp ? ".bmp" : ".bin")), std::ios::binary);
        if (bmp) {                              // add the file header resources omit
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
    std::ofstream list(out / "functions.txt");
    list << std::hex;
    for (auto& e : m.rva) list << m.base + e.second << " " << e.first << "\n";
    const char* prefix[] = {"Cnd", "Act", "Exp"};
    for (int k = 0; k < 3; k++)
        for (size_t i = 0; i < jumps[k].size(); i++) list << std::hex << jumps[k][i] << " " << prefix[k] << std::dec << i << "\n";
    list.close();
    decompile(fs::absolute(in), fs::absolute(out));
    std::cout << "Saved to " << fs::absolute(out).string() << "\x1b[0m\n";
}
