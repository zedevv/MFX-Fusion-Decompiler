#pragma once
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif
namespace fs = std::filesystem;
struct Res { uint32_t type, id, off, size; };
struct Ace { int code, name, flags; std::vector<int> types; };
struct Sec { uint32_t va, off, raw; bool exec; };

struct Mfx {
    std::vector<uint8_t> d; std::vector<Sec> secs; std::vector<Res> res;
    std::map<int, std::string> str; std::map<std::string, uint32_t> rva; uint32_t base = 0; std::vector<std::string> exports;
    std::vector<std::vector<Ace>> tables;   // conditions, actions, expressions

    uint32_t u16(size_t o) const { return o + 2 <= d.size() ? d[o] | d[o + 1] << 8 : 0; }
    uint32_t u32(size_t o) const { return u16(o) | u16(o + 2) << 16; }
    size_t off(uint32_t rva) const {
        for (auto& s : secs) if (rva >= s.va && rva - s.va < s.raw) return s.off + rva - s.va;
        return d.size();
    }
    bool code(uint32_t va) const {
        for (auto& s : secs) if (s.exec && va - base >= s.va && va - base - s.va < s.raw) return true;
        return false;
    }
    void walk(size_t base, size_t dir, int level, uint32_t type, uint32_t id) {
        uint32_t n = u16(dir + 12) + u16(dir + 14);
        for (uint32_t i = 0; i < n && i < 4096; i++) {
            size_t e = dir + 16 + 8 * i;
            uint32_t name = u32(e), to = u32(e + 4), key = name & 0x80000000 ? 0 : name;
            if (to & 0x80000000) {
                if (level < 2) walk(base, base + (to & 0x7fffffff), level + 1,
                                    level == 0 ? key : type, level == 1 ? key : id);
            } else {
                Res r{type, id, (uint32_t)off(u32(base + to)), u32(base + to + 4)};
                if (r.off <= d.size() && r.size <= d.size() - r.off) res.push_back(r);
            }
        }
    }
    bool load(const fs::path& path) {
        std::ifstream f(path, std::ios::binary); if (!f) return false;
        d.assign(std::istreambuf_iterator<char>(f), {});
        if (d.size() < 0x200 || d[0] != 'M' || d[1] != 'Z') return false;
        size_t p = u32(0x3c), o = p + 24;
        if (u16(o) != 0x10b) return false;               // 32-bit DLLs only
        for (uint32_t i = 0; i < u16(p + 6); i++) {
            size_t h = o + u16(p + 20) + 40 * i;
            secs.push_back({u32(h + 12), u32(h + 20), u32(h + 16), (u32(h + 36) & 0x20000000) != 0});
        }
        base = u32(o + 28);
        if (u32(o + 96)) {
            size_t e = off(u32(o + 96)), names = off(u32(e + 32));
            for (uint32_t i = 0; i < u32(e + 24) && i < 4096; i++) {
                std::string s;
                for (size_t c = off(u32(names + 4 * i)); c < d.size() && d[c]; c++) s += (char)d[c];
                exports.push_back(s);
                rva[s] = u32(off(u32(e + 28)) + 4 * u16(off(u32(e + 36)) + 2 * i));
            }
        }
        if (u32(o + 112)) { size_t r = off(u32(o + 112)); walk(r, r, 0, 0, 0); }
        for (auto& r : res) if (r.type == 6) {           // string tables
            size_t q = r.off;
            for (int i = 0; i < 16; i++) {
                uint32_t n = u16(q); q += 2; std::string s;
                for (uint32_t k = 0; k < n; k++, q += 2) s += (char)d[q < d.size() ? q : 0];
                if (n) str[(r.id - 1) * 16 + i] = s;
            }
        }
        scan(); return true;
    }
    // MMF2 SDK record: menuId, stringId, code, flags, n, types[n], stringIds[n]
    void scan() {
        for (size_t p = 0; p + 10 <= d.size(); p += 2) {
            std::vector<Ace> t; size_t q = p;
            while (q + 10 <= d.size()) {
                uint32_t menu = u16(q), name = u16(q + 2), n = u16(q + 8);
                if (menu < 20000 || menu > 40000 || u16(q + 4) != t.size() || n > 16 || (t.empty() && !str.count(name))) break;
                Ace a{(int)t.size(), (int)name, (int)u16(q + 6), {}};
                for (uint32_t i = 0; i < n; i++) a.types.push_back(u16(q + 10 + 2 * i));
                t.push_back(a); q += 10 + 4 * n;
            }
            if (t.size() > 1) { tables.push_back(t); p = q - 2; }
        }
    }
    std::string label(const Ace& a) const {
        std::string s = str.count(a.name) ? str.at(a.name) : "unnamed";
        for (char& c : s) if ((unsigned char)c < 32 || c == '*' || c == '\\') c = ' ';
        return s;
    }
};

inline std::string rgb(int r, int g, int b) {
    return "\x1b[38;2;" + std::to_string(r) + ";" + std::to_string(g) + ";" + std::to_string(b) + "m";
}
inline void enableColour() {
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD m = 0;
    if (GetConsoleMode(h, &m)) SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#endif
}
inline std::string ask(const char* q) {
    std::cout << q; std::string s; std::getline(std::cin, s);
    if (s.size() > 1 && s.front() == '"' && s.back() == '"') s = s.substr(1, s.size() - 2);
    return s;
}
static const char* KIND[] = {"condition", "action", "expression"};
