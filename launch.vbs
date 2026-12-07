Dim fso, sh, d
Set fso = CreateObject("Scripting.FileSystemObject")
d = fso.GetParentFolderName(WScript.ScriptFullName)
Set sh = CreateObject("Shell.Application")
sh.ShellExecute "cmd.exe", "/c """ & d & "\Setup.bat""", d, "runas", 0