<picture>
  <img width="792" height="227" alt="fallback" src="https://github.com/user-attachments/assets/13b98ba9-93ab-45b8-87c2-a459f89c5c40" />
</picture>
  
A program that decompiles .mfx files (Clickteam Extensions) into a rebuilt C++ project and pseudocode, using Unicorn, Capstone and Ghidra's SRE framework.

## Prerequisites  
- **For the program itself to run**  
Visual Studio 2022 (Or newer) with [Desktop development with C++](https://learn.microsoft.com/en-us/cpp/build/vscpp-step-0-installation?view=msvc-180) installed

- **For the Ghidra decompiler**  
[Ghidra 12.2](https://github.com/nationalsecurityagency/ghidra) (Or newer)  
[JDK25 LTS](https://adoptium.net/en-GB) (Or newer)  
<sup> (Optional but recommended) </sup>

- **And to recover project files and more**  
[Python 3.8](https://www.python.org/downloads/release/python-3153/?googsrc=ai-uk) (Or newer)  
+ `py -3 -m pip install unicorn pefile capstone` to recover the project files and etc using `recover.py`  
<sup> (Optional but recommended) </sup>

## Usage  
Once you have done the prerequisites, download the zip from main and you'll find a folder with `build.bat` and all the source code.  
Then open X64 Native Tools Command Prompt for VS and then do the command `cd C:\Users\%USERNAME%\Downloads\MFXFD` pointing at the MFXFD folder.  
<img width="744" height="194" alt="image" src="https://github.com/user-attachments/assets/51eecf9b-4df8-41ce-9dfd-cfe75b4e5d8f" />  

then type in `build.bat` and it should build the application named `MFXFD`  
<img width="306" height="47" alt="image" src="https://github.com/user-attachments/assets/e9f9f07a-3cd5-4593-9fad-54f8436b509e" />  
<img width="658" height="297" alt="image" src="https://github.com/user-attachments/assets/1cca1942-4190-4e73-811a-d48607c18d06" />  

## Using the program  
After building it, open the application and point at the folder with the .mfx inside (also type in the file name after and the .mfx extension).  
it should then ask you to point at Ghidras folder (optional) and start decompiling (If you do not have JDK25 LTS, it will not run).  
After it has decompiled the file, it should appear in a subfolder inside `MFXFD/Dumps`, Congrats you've decompiled a CTF extension.  
(This does not dump the fusion side of stuff like Icons and whatnot)  

## Building a .mfx using it  
Once you've built MFXFD and opened the program (and decompiled something/gotten the source of a CTF extension), Navigate to Source Folder and input the filepath where a .vcxproj file lies.  
<img width="181" height="99" alt="image" src="https://github.com/user-attachments/assets/27054cca-398c-4848-93d7-b8d1d63b59e6" />  
  
<img width="497" height="63" alt="image" src="https://github.com/user-attachments/assets/56854185-a616-45a4-81d7-8d6f7cd7d2d1" />  

Then select MFX Builder and press Enter, this should start the process of it being compiled into a .mfx file.  
<img width="149" height="52" alt="image" src="https://github.com/user-attachments/assets/6ea64c13-9a2f-4123-8799-9062e8d31c1c" />  
Once its done compiling, a `Release` folder should pop up inside `Dumps`, where your newly build .mfx is. (This is only recommended for recompiling extensions, if you want to build your own, use Clickteams SDK)

## Miscellaneous
It can't get the original source code back, because some of it is lost when a `.mfx` is built. `recover.py` rebuilds a project skeleton from what's left, which you can recompile but the functions that did the work are completely empty. The Ghidra decompiler option produces pseudocode to help you fill them in by yourself.  
  
***NOT APPROVED BY CLICKTEAM***  
  
<sup> Also heavily inspired by NebulaFD, if you haven't noticed ;) </sup>
