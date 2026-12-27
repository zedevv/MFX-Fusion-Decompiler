# MFX Constructor

## Build
1. Install Visual Studio 2022 with **Desktop development with C++**.
2. Open "x64 Native Tools Command Prompt for VS 2022", `cd` to this folder, run `build.bat`.

## Use
Run `MFXConstructor.exe` and enter a path. Output goes to `Dumps\`.
- **An `.mfx` file:** dumps strings, exports, resources and a C++ skeleton. It does not recover the original logic.
- **A source folder:** builds an `.mfx`. The folder needs the Clickteam SDK headers and libraries, plus a `.vcxproj`, or `.cpp` files with the SDK's `.def`.

## Decompiling (optional)
Install Ghidra and the JDK its install guide asks for, then run Ghidra once so it can find the JDK.
Set `GHIDRA_HOME` to the Ghidra folder, or type the path when asked.
Constructor writes `decompiled.c`: pseudocode, not the original source, and it will not compile as is.
The routines are named `Cnd0`, `Act0`, `Exp0` and so on.
