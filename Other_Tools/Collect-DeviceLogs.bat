@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ===========================================================================================
REM  Collect-DeviceLogs.bat
REM
REM  Copies the logs needed to troubleshoot PowerDeploy and Autopilot on this PC to:
REM      <drive>\Logs\<serial number>\<yyyy-MM-dd_HHmmss>\
REM
REM  Collected (each one is skipped if it does not exist):
REM    PowerDeploy\<folder>              C:\ProgramData\PowerDeploy--<MODE>\Logs  (every deploy mode)
REM    EspKeepAwake\<folder>             The ESP keep-awake logs from each PowerDeploy--<MODE>\Logs\Config_Logs
REM    EspKeepAwake\WorkFolder           Only while keep-awake is still active (it removes itself when done)
REM    IntuneManagementExtension         C:\ProgramData\Microsoft\IntuneManagementExtension\Logs
REM    AutopilotBranding                 C:\ProgramData\Microsoft\AutopilotBranding
REM    MDMDiagReport.zip                 MDM diagnostics: Autopilot, enrollment, provisioning
REM
REM  Usage:  run as administrator.  Collect-DeviceLogs.bat [drive]   (default drive: D:)
REM          Example:  Collect-DeviceLogs.bat E:
REM          During Autopilot / OOBE: press Shift+F10 and run it from the USB drive.
REM ===========================================================================================

set "TARGETDRIVE=%~1"
if "%TARGETDRIVE%"=="" set "TARGETDRIVE=D:"
if not "%TARGETDRIVE:~-1%"==":" set "TARGETDRIVE=%TARGETDRIVE%:"

REM --- Administrator check: the PowerDeploy and Intune log folders are readable by administrators only.
net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Run this from an administrator command prompt. Nothing was copied.
    goto :Fail
)

if not exist "%TARGETDRIVE%\" (
    echo [ERROR] Drive %TARGETDRIVE% was not found. Plug in the drive, or pass another drive letter, for example: %~nx0 E:
    goto :Fail
)

REM --- Serial number and date-time (WMIC is not used: it is removed from current Windows builds).
set "SERIAL="
for /f "usebackq delims=" %%S in (`powershell.exe -NoProfile -NonInteractive -Command "$s = [string](Get-CimInstance -ClassName Win32_BIOS).SerialNumber; $s = ($s.Trim() -replace '[^A-Za-z0-9._-]', '_'); if ($s) { $s } else { $env:COMPUTERNAME }"`) do set "SERIAL=%%S"
if "%SERIAL%"=="" set "SERIAL=%COMPUTERNAME%"

set "STAMP="
for /f "usebackq delims=" %%T in (`powershell.exe -NoProfile -NonInteractive -Command "Get-Date -Format 'yyyy-MM-dd_HHmmss'"`) do set "STAMP=%%T"
if "%STAMP%"=="" set "STAMP=unknown-time"

set "DEST=%TARGETDRIVE%\Logs\%SERIAL%\%STAMP%"
mkdir "%DEST%" 2>nul
if not exist "%DEST%\" (
    echo [ERROR] Could not create %DEST%. Nothing was copied.
    goto :Fail
)

echo.
echo Collecting logs for %COMPUTERNAME% (serial %SERIAL%)
echo Destination: %DEST%
echo.

REM --- PowerDeploy logs, every deploy mode (C:\ProgramData\PowerDeploy--PRODUCTION, --PUBLIC-DEVELOPMENT, ...).
set "FOUNDPD=0"
for /d %%D in ("%ProgramData%\PowerDeploy--*") do (
    if exist "%%D\Logs\" (
        set "FOUNDPD=1"
        call :CopyFolder "%%D\Logs" "%DEST%\PowerDeploy\%%~nxD" "PowerDeploy logs (%%~nxD)"
    )
)
if "%FOUNDPD%"=="0" echo [SKIP] PowerDeploy logs: no %ProgramData%\PowerDeploy--*\Logs folder.

REM --- ESP keep-awake, in its own folder so it is easy to find.
REM     Its logs live in each PowerDeploy--<MODE>\Logs\Config_Logs (already copied above); copied again here.
set "FOUNDKA=0"
for /d %%D in ("%ProgramData%\PowerDeploy--*") do (
    if exist "%%D\Logs\Config_Logs\PowerDeploy-EspKeepAwake_*" (
        set "FOUNDKA=1"
        robocopy "%%D\Logs\Config_Logs" "%DEST%\EspKeepAwake\%%~nxD" "PowerDeploy-EspKeepAwake_*" /COPY:DAT /R:1 /W:1 /XJ /NFL /NDL /NJH /NJS /NP >nul
    )
)
REM     Builds before 2026-12-15 logged to the Intune log folder instead.
if exist "%ProgramData%\Microsoft\IntuneManagementExtension\Logs\PowerDeploy-EspKeepAwake*.log" (
    set "FOUNDKA=1"
    robocopy "%ProgramData%\Microsoft\IntuneManagementExtension\Logs" "%DEST%\EspKeepAwake\OlderBuild-IntuneLogFolder" "PowerDeploy-EspKeepAwake*.log" /COPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >nul
)
if "%FOUNDKA%"=="1" (
    echo [ OK ] ESP keep-awake logs
) else (
    echo [SKIP] ESP keep-awake logs: none found. The keep-awake script has not run on this PC.
)

REM     The work folder exists only while keep-awake is active: it deletes itself when keep-awake ends.
if exist "%ProgramW6432%\PowerDeploy-EspKeepAwake\" (
    call :CopyFolder "%ProgramW6432%\PowerDeploy-EspKeepAwake" "%DEST%\EspKeepAwake\WorkFolder" "ESP keep-awake work folder - keep-awake is still active on this PC"
) else (
    echo [ OK ] ESP keep-awake work folder: not present, which is normal once keep-awake has finished and removed itself.
)

REM --- Intune Management Extension logs (also holds the ESP keep-awake log of older builds).
call :CopyFolder "%ProgramData%\Microsoft\IntuneManagementExtension\Logs" "%DEST%\IntuneManagementExtension" "Intune Management Extension logs"

REM --- AutopilotBranding log and tag file.
call :CopyFolder "%ProgramData%\Microsoft\AutopilotBranding" "%DEST%\AutopilotBranding" "AutopilotBranding"

REM --- MDM diagnostics (Autopilot, enrollment, provisioning). Takes a minute or two.
echo [....] MDM diagnostics report (this can take a few minutes)...
"%SystemRoot%\System32\MdmDiagnosticsTool.exe" -area "Autopilot;DeviceEnrollment;DeviceProvisioning" -zip "%DEST%\MDMDiagReport.zip" >nul 2>&1
if exist "%DEST%\MDMDiagReport.zip" (
    echo [ OK ] MDM diagnostics report
) else (
    echo [WARN] MDM diagnostics report could not be created.
)

echo.
echo Done. Logs are in %DEST%
echo.
pause
endlocal
exit /b 0

REM -------------------------------------------------------------------------------------------
REM  :CopyFolder <source> <destination> <label>
REM  robocopy exit codes 0-7 mean success; 8 or higher means some files could not be copied.
REM -------------------------------------------------------------------------------------------
REM  No parenthesized blocks here: the label may contain parentheses.
REM -------------------------------------------------------------------------------------------
:CopyFolder
if exist "%~1\" goto :CopyFolderRun
echo [SKIP] %~3: %~1 not found.
exit /b 0
:CopyFolderRun
robocopy "%~1" "%~2" /E /COPY:DAT /R:1 /W:1 /XJ /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto :CopyFolderWarn
echo [ OK ] %~3
exit /b 0
:CopyFolderWarn
echo [WARN] %~3: some files could not be copied, possibly in use.
exit /b 0

:Fail
echo.
pause
endlocal
exit /b 1
