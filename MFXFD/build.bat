@echo off
rem Run from "x64 Native Tools Command Prompt for VS 2022"
rc /nologo MFXFD.rc || exit /b 1
cl /nologo /std:c++17 /EHsc /O2 constructor.cpp MFXFD.res /Fe:MFXFD.exe
