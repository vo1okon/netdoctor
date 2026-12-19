' Silent zero-console launcher for netdoctor GUI (no cmd.exe / conhost.exe flash)
Option Explicit
Dim fso, shell, env, root, pyw, winws, sb, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
root = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = root
Set env = shell.Environment("PROCESS")
env("PYTHONUTF8") = "1"
env("PYTHONIOENCODING") = "utf-8"
If Len(env("PYTHONPATH")) > 0 Then
    env("PYTHONPATH") = root & "\src;" & env("PYTHONPATH")
Else
    env("PYTHONPATH") = root & "\src"
End If
pyw = root & "\.venv\Scripts\pythonw.exe"
winws = root & "\bin\winws2.exe"
sb = root & "\bin\sing-box.exe"
If fso.FileExists(pyw) And fso.FileExists(winws) And fso.FileExists(sb) Then
    cmd = """" & pyw & """ -m netdoctor.gui"
    shell.Run cmd, 0, False
Else
    cmd = """" & root & "\install.bat"""
    shell.Run cmd, 1, False
End If
