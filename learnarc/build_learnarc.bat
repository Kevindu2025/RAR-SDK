@echo off
rem build_learnarc.bat - build learnarc.exe (teaching compressor)
rem Requires: VS BuildTools (cl.exe), x64
setlocal
set OUT=%~dp0
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>&1
if errorlevel 1 (echo FAILED: VS env & exit /b 1)

cl /nologo /O2 /W3 /EHsc /utf-8 /D_CRT_SECURE_NO_WARNINGS /Fe:%OUT%learnarc.exe "%OUT%src\main.cpp" /link advapi32.lib
if exist %OUT%learnarc.exe (echo OK: %OUT%learnarc.exe) else (echo BUILD FAILED)
exit /b 0
