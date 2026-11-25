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
rem   test_hp.exe       RAR5 header encryption (-hp) vs official Rar.exe
rem                     (only when Rar.exe is available - see below)
rem
rem Run without arguments to build and run everything.
rem Pass /buildonly to build without running.
rem
rem Requires: VS BuildTools with the C toolset, x64, and a built
rem bin\rarsdk.lib (run build_rarsdk.bat first).
rem
rem test_hp.exe compares the SDK's -hp writer against the official WinRAR
rem binary, which only exists on the 'research' branch (or via fetch_winrar.bat).
rem It is looked up as ..\Rar.exe, then via the RAREXE environment variable, and
rem silently skipped when absent - 'main' must stay buildable and testable
rem without the proprietary binaries.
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

rem --- locate the official WinRAR binary (interop tests only) ---
set HAVE_RAR=0
if exist "%SDK%..\Rar.exe" set HAVE_RAR=1
if defined RAREXE if exist "%RAREXE%" set HAVE_RAR=1

set LIBS=%OUT%\rarsdk.lib advapi32.lib user32.lib shell32.lib ole32.lib
set OPTS=/nologo /O2 /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS /I%SDK% /Fe
set TARGETS=test_all test_larc test_sdk hashfile bench
if %HAVE_RAR% EQU 1 set TARGETS=%TARGETS% test_hp

echo === building test programs ===
cd /d %SDK%
set FAILED=0
for %%T in (%TARGETS%) do (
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
if %HAVE_RAR% EQU 0 (
  rem do not leave a stale interop binary behind that a later run could
  rem mistake for a fresh result
  if exist %OUT%\test_hp.exe del /q %OUT%\test_hp.exe
  echo   skipped test_hp.exe ^(Rar.exe not found - research branch only^)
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
echo === checking the public export surface ===
python "%SDK%tools\check_exports.py" --dll
set RC0=%errorlevel%
if %RC0% NEQ 0 (
  echo.
  echo Export surface check FAILED.
  exit /b 1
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

set RC3=0
set RC4=0
set RAN_HP=0
if %HAVE_RAR% EQU 1 (
  echo.
  echo === running test_hp.exe ===
  test_hp.exe
  set RC3=!errorlevel!
  set RAN_HP=1

  echo.
  echo === running tools\interop_matrix.py ===
  python "%SDK%tools\interop_matrix.py"
  set RC4=!errorlevel!
)

set RC5=0
set RAN_PACK4=0
if exist "%SDK%..\_rev\pack4\build_pack4.bat" if exist "%SDK%..\Rar.exe" (
  rem RAR4 store/PPMd writer - research branch only, proprietary code
  echo.
  echo === running _rev\pack4 - RAR4 store/PPMd ===
  pushd "%SDK%..\_rev\pack4"
  call build_pack4.bat >nul 2>&1
  if not exist rar4pack.exe (
    set RC5=1
  ) else (
    python test_pack4.py
    set RC5=!errorlevel!
  )
  set RAN_PACK4=1
  popd
)

echo.
echo === summary ===
if %RC0% EQU 0 (echo   export surface  PASS) else (echo   export surface  FAIL rc=%RC0%)
if %RC1% EQU 0 (echo   test_all.exe   PASS) else (echo   test_all.exe   FAIL rc=%RC1%)
if %RC2% EQU 0 (echo   test_larc.exe  PASS) else (echo   test_larc.exe   FAIL rc=%RC2%)
if %RAN_HP% EQU 1 (
  if !RC3! EQU 0 (echo   test_hp.exe    PASS) else (echo   test_hp.exe    FAIL rc=!RC3!)
  if !RC4! EQU 0 (echo   interop matrix PASS) else (echo   interop matrix FAIL rc=!RC4!)
) else (
  echo   test_hp.exe    SKIPPED ^(no Rar.exe^)
  echo   interop matrix SKIPPED ^(no Rar.exe^)
)
if !RAN_PACK4! EQU 1 (
  if !RC5! EQU 0 (echo   RAR4 PPMd      PASS) else (echo   RAR4 PPMd      FAIL rc=!RC5!)
)

if %RC1% NEQ 0 exit /b %RC1%
if %RC2% NEQ 0 exit /b %RC2%
if %RAN_HP% EQU 1 if !RC3! NEQ 0 exit /b !RC3!
if %RAN_HP% EQU 1 if !RC4! NEQ 0 exit /b !RC4!
if !RAN_PACK4! EQU 1 if !RC5! NEQ 0 exit /b !RC5!
echo.
echo ALL TESTS PASSED
exit /b 0
