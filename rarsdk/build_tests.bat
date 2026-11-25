@echo off
rem ============================================================================
rem build_tests.bat - build and run the rarsdk test suite.
rem
rem Produces (in bin\):
rem   test_all.exe      every public API function, per-assertion PASS/FAIL
rem   test_larc.exe     LArc container + primitives end-to-end
rem   test_sdk.exe      RAR5 end-to-end (legacy, path-hardcoded)
rem   hashfile.exe      BLAKE2sp + CRC32 of a file
rem   bench.exe         throughput of CRC32 / Blake2sp / AES / SHA-256
rem
rem Run without arguments to build and run everything.
rem Pass /buildonly to build without running.
rem
rem Requires: VS BuildTools with the C toolset, x64, and a built
rem bin\rarsdk.lib (run build_rarsdk.bat first).
rem ============================================================================
setlocal enabledelayedexpansion
set VC=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat
set SDK=%~dp0
set OUT=%SDK%\bin
set BUILDONLY=0
if /i "%~1"=="/buildonly" set BUILDONLY=1

if not exist %OUT% mkdir %OUT%

call "%VC%" x64 >nul 2>&1
if errorlevel 1 (echo FAILED: VS env & exit /b 1)

if not exist %OUT%\rarsdk.lib (
  echo FAILED: %OUT%\rarsdk.lib not found - run build_rarsdk.bat first
  exit /b 1
)

set LIBS=%OUT%\rarsdk.lib advapi32.lib user32.lib shell32.lib ole32.lib
set OPTS=/nologo /O2 /W3 /utf-8 /I%SDK% /Fe

echo === building test programs ===
cd /d %SDK%
set FAILED=0
for %%T in (test_all test_larc test_sdk hashfile bench) do (
  rem Delete the previous binary FIRST: if the compile fails, the stale exe
  rem must not be left behind to be run and reported as a pass.
  if exist %OUT%\%%T.exe del /q %OUT%\%%T.exe
  cl %OPTS%:%OUT%\%%T.exe %%T.c %LIBS% >%OUT%\%%T.build.log 2>&1
  if not exist %OUT%\%%T.exe (
    echo   compile FAILED: %%T
    type %OUT%\%%T.build.log
    set /a FAILED+=1
  ) else (
    echo   built %%T.exe
  )
)
if %FAILED% GTR 0 (
  echo.
  echo Compilation errors occurred.
  exit /b 1
)

if %BUILDONLY% EQU 1 (
  echo.
  echo === build only, skipping run ===
  exit /b 0
)

echo.
echo === running test_all.exe ===
cd /d %OUT%
test_all.exe
set RC1=%errorlevel%

echo.
echo === running test_larc.exe ===
test_larc.exe
set RC2=%errorlevel%

echo.
echo === summary ===
if %RC1% EQU 0 (echo   test_all.exe  PASS) else (echo   test_all.exe  FAIL rc=%RC1%)
if %RC2% EQU 0 (echo   test_larc.exe PASS) else (echo   test_larc.exe FAIL rc=%RC2%)

if %RC1% NEQ 0 exit /b %RC1%
if %RC2% NEQ 0 exit /b %RC2%
echo.
echo ALL TESTS PASSED
exit /b 0
