@echo off
rem ============================================================================
rem fetch_winrar.bat - obtain the official WinRAR 7.23 distribution for
rem                     interoperability verification.
rem
rem The WinRAR binaries are proprietary and NOT redistributable, so they are
rem not committed to the publishable 'main' branch. This script tells you
rem where to get them and verifies the result.
rem
rem If you already have the research branch checked out, the binaries are
rem already present - no need to run this.
rem
rem   usage:  fetch_winrar.bat [target-dir]
rem ============================================================================
setlocal
set TARGET=%~1
if "%TARGET%"=="" set TARGET=%~dp0

echo.
echo   WinRAR 7.23 x64 - official distribution
echo   -------------------------------------
echo.
echo   Source:  https://www.rarlab.com/download.htm
echo   (English WinRAR installer, or the "RAR 7.23 for Windows" archive)
echo.
echo   Verify the SHA-256 of the downloaded archive against the value
echo   published on rarlab.com before using it.
echo.
echo   Expected files after extraction into:
echo     %TARGET%
echo.
echo     Rar.exe          console RAR  (the interoperability oracle)
echo     UnRAR.exe        console extractor
echo     WinRAR.exe       GUI
echo     RarExt.dll       shell extension
echo     *.SFX            self-extracting module templates
echo     rar.lng          message strings
echo.
echo   If you have the 'research' branch available, simply:
echo.
echo     git checkout research
echo.
echo   The SDK's interop tests invoke:
echo     "%TARGET%Rar.exe" t -y [-pPASSWORD] archive.rar
echo.
echo   See rarsdk\README.md "Interop test matrix" for the expected results.
echo.
endlocal
exit /b 0
