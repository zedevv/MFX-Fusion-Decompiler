// Title screen, keys and menus.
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

#define BRIGHT rgb(140, 235, 94)
#define GREEN  rgb(81, 218, 13)
#define GREY   rgb(130, 140, 130)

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
    for (int i = 0; i < 5; i++)                 // darker green at the top, lighter at the bottom
        std::cout << rgb(81 + 22 * i, 218 + 8 * i, 13 + 32 * i) << std::string(pad, ' ') << TITLE[i] << "\x1b[K\n";
    std::cout << GREEN << std::string(std::max(1, width - 1), '_') << "\x1b[K\n\x1b[K\n";
}

inline void screen() { std::cout << "\x1b[2J\x1b[H"; banner(); std::cout << BRIGHT; }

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
    if (c == 27) {                              // arrow keys arrive as ESC [ A / B
        raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 1; tcsetattr(0, TCSANOW, &raw);
        if (read(0, seq, 1) == 1 && read(0, seq + 1, 1) == 1) c = 0;
    }
    tcsetattr(0, TCSANOW, &old);
    if (c == 0) return seq[1] == 'A' ? UP : seq[1] == 'B' ? DOWN : OTHER;
#endif
    return c == ' ' ? SPACE : c == '\r' || c == '\n' ? ENTER : c == 27 || c == 3 ? ESC : OTHER;
}

// Arrow-key menu. With boxes, <space> ticks tasks and item 0 (Quit) always runs last.
// Returns the chosen indexes, or nothing on <esc>.
inline std::vector<int> menu(const std::string& head, const std::vector<std::string>& items, bool boxes) {
    std::vector<bool> on(items.size());
    int n = (int)items.size(), at = boxes ? 1 : 0;
    std::cout << "\x1b[2J";
    for (;;) {
        std::cout << "\x1b[H";
        banner();
        std::cout << BRIGHT << head << "\x1b[K\n\x1b[K\n";
        for (int i = 0; i < n; i++) {
            std::cout << (i == at ? GREEN + "> " : GREY + "  ");
            if (boxes) std::cout << (on[i] ? "[x] " : "[ ] ");
            std::cout << items[i] << "\x1b[K\n";
        }
        std::cout << GREY << "\x1b[K\n";
        if (boxes) std::cout << "(Press " << BRIGHT << "<space>" << GREY << " to select a task, " << BRIGHT << "<enter>"
                             << GREY << " to execute, <esc> to go back)\n(Quit will always execute last.)";
        else std::cout << "(Press " << BRIGHT << "<enter>" << GREY << " to choose, <esc> to quit)";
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
    if (chosen.empty()) chosen.push_back(at);   // nothing ticked: run the highlighted one
    return chosen;
}
