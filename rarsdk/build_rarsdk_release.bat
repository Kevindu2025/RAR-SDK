@echo off
rem build_rarsdk_release.bat - release build of rarsdk.dll
rem   * Whole-program optimization (/GL + /LTCG)
rem   * NDEBUG (disable asserts)
rem   * /arch:AVX2 (CPU SIMD where supported)
rem   * /OPT:REF /OPT:NOICF (drop unused, but keep COMDATs distinct)
rem     ICF is deliberately OFF: it folds functions with identical bodies and
rem     then records the export as 'name = othername'. rarsdk_LArcWriterFree
rem     and rarsdk_LArcReaderClose are both just 'delete ptr', so with ICF the
rem     export table claimed the writer free was bound to the reader close -
rem     indistinguishable from a missing-dllexport bug. A few KB of DLL size is
rem     a good trade for an unambiguous export table.
rem   * Generates rarsdk.pdb alongside rarsdk.dll
rem   * Stripped of any debug instrumentation
setlocal enabledelayedexpansion
set VC=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat
set SDK=%~dp0
set OBJ=%SDK%\obj_release
set OUT=%SDK%\bin

rem ---- 1. clean previous release artifacts ----
if exist %OBJ% rd /s /q %OBJ%
if exist %OUT%\rarsdk.dll   del /q %OUT%\rarsdk.dll
if exist %OUT%\rarsdk.exp   del /q %OUT%\rarsdk.exp
if exist %OUT%\rarsdk.lib   del /q %OUT%\rarsdk.lib
if exist %OUT%\rarsdk.pdb   del /q %OUT%\rarsdk.pdb
mkdir %OBJ% 2>nul
mkdir %OUT% 2>nul

rem ---- 2. VS environment ----
call "%VC%" x64 >nul 2>&1
if errorlevel 1 (echo FAILED: VS env & exit /b 1)

rem ---- 3. flags ----
rem NOTE: /openmp is deliberately NOT enabled. A previous revision used it to
rem parallelise the three RAR5 PBKDF2 checkpoints in rs_writer.cpp, but those
rem are one serial chain over shared state (UnRAR 7.23 crypt5.cpp), so the
rem parallel version silently produced wrong keys for lg2 >= 12. Nothing in
rem this SDK uses OpenMP today - do not add it back without reading
rem rs_writer.cpp's pbkdf2_rar5() first.
set DEFS=/DRARSDK_BUILD /DRARDLL /DUNRAR /DSILENT /D_FILE_OFFSET_BITS=64 /D_LARGEFILE_SOURCE /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX /DNDEBUG
set OPTS=/nologo /O2 /Ob2 /Oi /Ot /GL /Gy /GF /arch:AVX2 /std:c++17 /utf-8 /W3 /EHsc /c %DEFS%
set LA_INC=/I%SDK%\include
set FAILED=0

rem ---- 4. UnRAR objects ----
echo [1/3] compiling UnRAR...
cd /d %SDK%\unrar
set SRC=rar strlist strfn pathfn smallfn global file filefn filcreat archive arcread unicode system crypt crc rawread encname resource match timefn rdwrfn consio options errhnd rarvm secpassword rijndael getbits sha1 sha256 blake2s hash extinfo extract volume list find unpack headers threadpool rs16 cmddata ui dll qopen filestr scantree isnt
for %%F in (%SRC%) do (
  cl %OPTS% /Fo%OBJ%\%%F.obj %%F.cpp >nul 2>&1
  if not exist %OBJ%\%%F.obj (echo   compile FAILED: %%F & set /a FAILED+=1)
)
if %FAILED% GTR 0 goto :showerr

rem ---- 5. writer objects ----
echo [2/3] compiling writer + learnarc wrappers...
cd /d %SDK%
for %%F in (rs_writer rs_aes rs_rs16 rs_create rs_bridge rs_extra rs_blake) do (
  cl %OPTS% /Fo%OBJ%\%%F.obj %%F.cpp >nul 2>&1
  if not exist %OBJ%\%%F.obj (echo   compile FAILED: %%F & set /a FAILED+=1)
)
for %%F in (la_sha256 la_aes la_lzh la_ppm la_larc la_aes_opt) do (
  cl %OPTS% %LA_INC% /Fo%OBJ%\%%F.obj %%F.cpp >nul 2>&1
  if not exist %OBJ%\%%F.obj (echo   compile FAILED: %%F & set /a FAILED+=1)
)
if %FAILED% GTR 0 goto :showerr

rem ---- 6. link ----
echo [3/3] linking rarsdk.dll...
cd /d %SDK%
link /nologo /LTCG /DLL /OPT:REF /OPT:NOICF /DYNAMICBASE /NXCOMPAT /DEBUG ^
  /OUT:%OUT%\rarsdk.dll /DEF:%SDK%\rarsdk.def /PDB:%OUT%\rarsdk.pdb ^
  %OBJ%\rar.obj %OBJ%\strlist.obj %OBJ%\strfn.obj %OBJ%\pathfn.obj %OBJ%\smallfn.obj ^
  %OBJ%\global.obj %OBJ%\file.obj %OBJ%\filefn.obj %OBJ%\filcreat.obj %OBJ%\archive.obj ^
  %OBJ%\arcread.obj %OBJ%\unicode.obj %OBJ%\system.obj %OBJ%\crypt.obj %OBJ%\crc.obj ^
  %OBJ%\rawread.obj %OBJ%\encname.obj %OBJ%\resource.obj %OBJ%\match.obj %OBJ%\timefn.obj ^
  %OBJ%\rdwrfn.obj %OBJ%\consio.obj %OBJ%\options.obj %OBJ%\errhnd.obj %OBJ%\rarvm.obj ^
  %OBJ%\secpassword.obj %OBJ%\rijndael.obj %OBJ%\getbits.obj %OBJ%\sha1.obj %OBJ%\sha256.obj ^
  %OBJ%\blake2s.obj %OBJ%\hash.obj %OBJ%\extinfo.obj %OBJ%\extract.obj %OBJ%\volume.obj ^
  %OBJ%\list.obj %OBJ%\find.obj %OBJ%\unpack.obj %OBJ%\headers.obj %OBJ%\threadpool.obj ^
  %OBJ%\rs16.obj %OBJ%\cmddata.obj %OBJ%\ui.obj %OBJ%\dll.obj %OBJ%\qopen.obj ^
  %OBJ%\rs_writer.obj %OBJ%\rs_aes.obj %OBJ%\rs_rs16.obj %OBJ%\rs_create.obj %OBJ%\rs_bridge.obj %OBJ%\rs_extra.obj %OBJ%\rs_blake.obj %OBJ%\filestr.obj %OBJ%\scantree.obj %OBJ%\isnt.obj ^
  %OBJ%\la_sha256.obj %OBJ%\la_aes.obj %OBJ%\la_lzh.obj %OBJ%\la_ppm.obj %OBJ%\la_larc.obj %OBJ%\la_aes_opt.obj ^
  /MACHINE:X64 advapi32.lib user32.lib shell32.lib ole32.lib
if not exist %OUT%\rarsdk.dll (echo LINK FAILED & exit /b 1)

echo.
echo === RELEASE OK ===
echo   %OUT%\rarsdk.dll
echo   %OUT%\rarsdk.lib
echo   %OUT%\rarsdk.pdb
exit /b 0

:showerr
echo Compilation errors occurred.
exit /b 1
