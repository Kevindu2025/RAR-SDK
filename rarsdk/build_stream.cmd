@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>&1
cl /nologo /O2 /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS /ID:\tmp\RAR\rarsdk /Fe:D:\tmp\RAR\rarsdk\bin\rrstream.exe D:\tmp\RAR\rarsdk\rr_stream_test.c D:\tmp\RAR\rarsdk\bin\rarsdk.lib psapi.lib
