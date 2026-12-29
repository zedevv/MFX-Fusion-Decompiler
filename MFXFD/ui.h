#pragma once
#include <algorithm>
#include <cstring>
#include "mfx.h"
#ifdef _WIN32
#include <conio.h>
#else
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

static const char* TITLE[] = {
R"( __  __   _____  __  __  _____   ____  )",
R"(|  \/  | |  ___| \ \/ / |  ___| |  _ \ )",
R"(| |\/| | | |_     \  /  | |_    | | | |)",
R"(| |  | | |  _|    /  \  |  _|   | |_| |)",
R"(|_|  |_| |_|     /_/\_\ |_|     |____/ )",
};

#define PINK   rgb(240, 3, 127)
#define CYAN   rgb(5, 157, 197)
#define YELLOW rgb(255, 250, 2)
#define GREY   rgb(140, 140, 140)

inline int consoleWidth() {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO i;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &i)) return i.srWindow.Right - i.srWindow.Left + 1;
#else
    winsize w; if (!ioctl(1, TIOCGWINSZ, &w) && w.ws_col) return w.ws_col;
#endif
    return 80;
}

inline void banner() {
    int width = consoleWidth(), pad = std::max(0, (width - (int)std::strlen(TITLE[0])) / 2);
    std::cout << "\x1b[K\n";
    for (int i = 0; i < 5; i++) {
        std::string row = TITLE[i];
        std::cout << std::string(pad, ' ') << PINK << row.substr(0, 24) << CYAN << row.substr(24, 8)
                  << YELLOW << row.substr(32) << "\x1b[K\n";
    }
    std::cout << CYAN << std::string(std::max(1, width - 1), '_') << "\x1b[K\n\x1b[K\n";
}

inline void screen() { std::cout << "\x1b[2J\x1b[H"; banner(); std::cout << CYAN; }

enum Key { UP, DOWN, SPACE, ENTER, ESC, OTHER };

inline Key readKey() {
    std::cout << std::flush;
#ifdef _WIN32
    int c = _getch();
    if (c == 0 || c == 224) { c = _getch(); return c == 72 ? UP : c == 80 ? DOWN : OTHER; }
#else
    termios old; tcgetattr(0, &old);
    termios raw = old; raw.c_lflag &= ~(ICANON | ECHO); raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &raw);
    unsigned char c = 0, seq[2] = {};
    if (read(0, &c, 1) != 1) c = 27;
    if (c == 27) {
        raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 1; tcsetattr(0, TCSANOW, &raw);
        if (read(0, seq, 1) == 1 && read(0, seq + 1, 1) == 1) c = 0;
    }
    tcsetattr(0, TCSANOW, &old);
    if (c == 0) return seq[1] == 'A' ? UP : seq[1] == 'B' ? DOWN : OTHER;
#endif
    return c == ' ' ? SPACE : c == '\r' || c == '\n' ? ENTER : c == 27 || c == 3 ? ESC : OTHER;
}

inline std::vector<int> menu(const std::string& head, const std::vector<std::string>& items, bool boxes) {
    std::vector<bool> on(items.size());
    int n = (int)items.size(), at = boxes ? 1 : 0;
    std::cout << "\x1b[2J";
    for (;;) {
        std::cout << "\x1b[H";
        banner();
        std::cout << CYAN << head << "\x1b[K\n\x1b[K\n";
        for (int i = 0; i < n; i++) {
            std::cout << (i == at ? YELLOW + "> " : GREY + "  ");
            if (boxes) std::cout << (on[i] ? "[x] " : "[ ] ");
            std::cout << items[i] << "\x1b[K\n";
        }
        std::cout << GREY << "\x1b[K\n";
        if (boxes) std::cout << "(Press " << PINK << "<space>" << GREY << " to select a task, " << PINK << "<enter>"
                             << GREY << " to execute, <esc> to go back)\n(Quit will always execute last.)";
        else std::cout << "(Press " << PINK << "<enter>" << GREY << " to choose, <esc> to quit)";
        std::cout << "\x1b[0m\x1b[J";
        Key k = readKey();
        if (k == UP) at = (at + n - 1) % n;
        if (k == DOWN) at = (at + 1) % n;
        if (k == SPACE && boxes) on[at] = !on[at];
        if (k == ESC) return {};
        if (k == ENTER) break;
    }
    std::vector<int> chosen;
    for (int i = 1; i < n; i++) if (on[i]) chosen.push_back(i);
    if (on[0]) chosen.push_back(0);
    if (chosen.empty()) chosen.push_back(at);
    return chosen;
}
