<picture>
  <img width="792" height="227" alt="fallback" src="https://github.com/user-attachments/assets/daf9e06e-5906-49c9-af34-bfe2f94cf083" />
</picture>
  
A program that's able to decompile .mfx (Clickteam Extension Files) back in their source code by also utilizing Ghidras SRE framework.

## Prerequisites  
[JDK25 LTS](https://adoptium.net/en-GB) (or higher)  
Visual Studio 2022 (Or above) with [Desktop development with C++](https://learn.microsoft.com/en-us/cpp/build/vscpp-step-0-installation?view=msvc-180) installed  
[Java 8.513](https://www.java.com/en/download/manual.jsp) (or higher)  
[Ghidra 12.2](https://github.com/nationalsecurityagency/ghidra) (or higher)  
[Python 3.15.3](https://www.python.org/downloads/release/python-3153/?googsrc=ai-uk) (or higher)  
And capstone: `pip install unicorn pefile capstone` to use recover the project files and etc using `recover.py`

## Usage  
Once you have done the prerequisites, download the zip from main and you'll find a folder with `build.bat` and all the source code.  
Then open X64 Native Tools Command Prompt for VS and then do the command `cd C:\Users\%USERNAME%\Downloads\MFXFD` pointing at the MFXFD folder.  
<img width="744" height="194" alt="image" src="https://github.com/user-attachments/assets/51eecf9b-4df8-41ce-9dfd-cfe75b4e5d8f" />  

then type in `build.bat` and it should build the application named `MFXFD`  
<img width="306" height="47" alt="image" src="https://github.com/user-attachments/assets/e9f9f07a-3cd5-4593-9fad-54f8436b509e" />  
<img width="674" height="333" alt="image" src="https://github.com/user-attachments/assets/bc55af99-5402-4303-b0e2-985aa40faf8b" />  


## Using the program  
After building it, open the application and point at the folder with the .mfx inside (also type in the file name after and the .mfx extension).  
it should then ask you to point at Ghidras folder (optional) and start decompiling (If you do not have JDK25 LTS runtime and Java installed, it will not run).  
After it has decompiled the file, it should appear in a subfolder inside `MFXFD/Dumps`, Congrats you've decompiled a CTF extension.  
(This does not dump the fusion side of stuff like Icons and whatnot)
  
***NOT APPROVED BY CLICKTEAM***  
  
<sup> Also heavily inspired by NebulaFD, if you haven't noticed ;) </sup>
