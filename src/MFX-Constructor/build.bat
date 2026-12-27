@echo off
rem Run from "x64 Native Tools Command Prompt for VS 2022"
cl /nologo /std:c++17 /EHsc /O2 constructor.cpp /Fe:MFXConstructor.exe
