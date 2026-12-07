Option Explicit
Dim fso, ws, src, dest
Set fso = CreateObject("Scripting.FileSystemObject")
Set ws  = CreateObject("WScript.Shell")

src  = fso.GetParentFolderName(WScript.ScriptFullName)
dest = ws.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\SystemLauncher"

If LCase(src) <> LCase(dest) Then
  On Error Resume Next
  fso.DeleteFolder dest, True
  fso.CopyFolder src, dest, True
  On Error GoTo 0
End If

If Not fso.FileExists(dest & "\Setup.bat") Then
  MsgBox "Could not stage System Launcher to:" & vbCrLf & dest, 16, "System Launcher"
  WScript.Quit 1
End If

CreateObject("Shell.Application").ShellExecute dest & "\Setup.bat", "", dest, "runas", 0