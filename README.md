<img width="792" height="227" alt="banner" src="https://github.com/user-attachments/assets/eb6d9233-480b-4fa9-9eb5-c57fd33fc065" />
  
A software that's able to decompile .mfx (Clickteam Extension Files) back in their source code by also utilizing Ghidras SRE framework.

## Prerequisites  
[JDK25 LTS](https://adoptium.net/en-GB) (or higher)  
[VS 2022](https://visualstudio.microsoft.com/downloads/) (Or above) with [Desktop development with C++](https://learn.microsoft.com/en-us/cpp/build/vscpp-step-0-installation?view=msvc-180) installed  
[Java 8.513](https://www.java.com/en/download/manual.jsp) (or higher)  
[Ghidra 12.2](https://github.com/nationalsecurityagency/ghidra) (or higher)  

## Usage  
Once you have done the prerequisites, download the zip from main and you'll find a folder with `build.bat` and all the source code.  
Then open X64 Native Tools Command Prompt for VS and then do the command `cd C:\Users\%USERNAME%\Downloads\MFX-Constructor` pointing at the MFX-Constructor folder.  
<img width="865" height="189" alt="image" src="https://github.com/user-attachments/assets/84624b2a-5973-4fc3-a529-233d004b23e8" />  

then type in `build.bat` and it should build the application named `MFX-Constructor`  
<img width="403" height="70" alt="image" src="https://github.com/user-attachments/assets/cfb0829d-e022-4703-94ac-d86237e86e09" />

<img width="632" height="202" alt="image" src="https://github.com/user-attachments/assets/eaf0d182-7003-4856-af10-6bda46b4d0ec" />  

## Using the program  
After building it, open the application and point at the folder with the .mfx inside (also type in the file name after and the .mfx extension).  
it should then ask you to point at Ghidras folder and start decompiling (If you do not have JDK25 LTS runtime and Java installed, it will not run).  
After it has decompiled the file, it should appear in a subfolder inside `MFX-Constructor/Dumps`, Congrats you've decompiled a CTF extension.
  
***NOT APPROVED BY CLICKTEAM***
