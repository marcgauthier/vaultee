@echo off
setlocal EnableDelayedExpansion

set "VAULTEE_FRAMEWORK=net8.0"
set "VAULTEE_RESTORE_OPTION="
set "VAULTEE_ALL=0"
set "VAULTEE_SIGN=0"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--all" (
    set "VAULTEE_ALL=1"
) else if /i "%~1"=="--net10" (
    set "VAULTEE_FRAMEWORK=net10.0"
) else if /i "%~1"=="--no-restore" (
    set "VAULTEE_RESTORE_OPTION=--no-restore"
) else if /i "%~1"=="--sign" (
    set "VAULTEE_SIGN=1"
) else (
    goto usage
)
shift
goto parse_args

:args_done
if "%VAULTEE_ALL%"=="1" if not "%VAULTEE_RESTORE_OPTION%"=="" (
    echo ERROR: --no-restore cannot be combined with --all because each target framework and architecture requires its own restore.
    exit /b 2
)

where dotnet >nul 2>&1
if errorlevel 1 (
    echo ERROR: Install the .NET SDK to build Vaultee.
    exit /b 1
)

pushd "%~dp0"
if errorlevel 1 exit /b 1

if not exist "build\" mkdir "build"
if errorlevel 1 (
    set "BUILD_EXIT=1"
    goto failed
)

if "%VAULTEE_ALL%"=="1" goto build_all

set "ARCH=%PROCESSOR_ARCHITECTURE%"
if not "%PROCESSOR_ARCHITEW6432%"=="" set "ARCH=%PROCESSOR_ARCHITEW6432%"
set "RID=win-x64"
if /i "%ARCH%"=="ARM64" set "RID=win-arm64"
if /i "%ARCH%"=="x86" set "RID=win-x86"

call :publish_one %VAULTEE_FRAMEWORK% %RID% Vaultee.exe
set "BUILD_EXIT=!ERRORLEVEL!"
if not "!BUILD_EXIT!"=="0" goto failed
goto cleanup_build

:build_all
call :publish_one net8.0 win-x64 Vaultee-net8-win-x64.exe
set "BUILD_EXIT=!ERRORLEVEL!"
if not "!BUILD_EXIT!"=="0" goto failed

call :publish_one net8.0 win-arm64 Vaultee-net8-win-arm64.exe
set "BUILD_EXIT=!ERRORLEVEL!"
if not "!BUILD_EXIT!"=="0" goto failed

call :publish_one net10.0 win-x64 Vaultee-net10-win-x64.exe
set "BUILD_EXIT=!ERRORLEVEL!"
if not "!BUILD_EXIT!"=="0" goto failed

call :publish_one net10.0 win-arm64 Vaultee-net10-win-arm64.exe
set "BUILD_EXIT=!ERRORLEVEL!"
if not "!BUILD_EXIT!"=="0" goto failed

:cleanup_build
for %%F in ("build\*") do (
    if /i not "%%~xF"==".exe" (
        del /f /q "%%~fF"
        if errorlevel 1 (
            set "BUILD_EXIT=1"
            goto failed
        )
    )
)
for /d %%D in ("build\*") do (
    rmdir /s /q "%%~fD"
    if errorlevel 1 (
        set "BUILD_EXIT=1"
        goto failed
    )
)

popd
if "%VAULTEE_ALL%"=="1" (
    echo Vaultee built successfully for all targets in "%~dp0build\":
    echo   - Vaultee-net8-win-x64.exe
    echo   - Vaultee-net8-win-arm64.exe
    echo   - Vaultee-net10-win-x64.exe
    echo   - Vaultee-net10-win-arm64.exe
) else (
    echo Vaultee built successfully for %VAULTEE_FRAMEWORK%: "%~dp0build\Vaultee.exe"
)
exit /b 0

:publish_one
set "TARGET_FW=%~1"
set "TARGET_RID=%~2"
set "TARGET_EXE=%~3"
set "PUBLISH_DIR=CLIENT\src\Vaultee\bin\Release\%TARGET_FW%-windows\%TARGET_RID%\publish"
if exist "%PUBLISH_DIR%\" rmdir /s /q "%PUBLISH_DIR%"
if errorlevel 1 exit /b 1

echo Publishing %TARGET_EXE% (%TARGET_FW%, %TARGET_RID%)...
dotnet publish "CLIENT\src\Vaultee\Vaultee.csproj" --configuration Release --runtime %TARGET_RID% --self-contained false -p:VaulteeTargetFramework=%TARGET_FW% -p:PublishSingleFile=true -p:CopyOutputSymbolsToPublishDirectory=false -p:DebugType=none --output "%PUBLISH_DIR%" --nologo %VAULTEE_RESTORE_OPTION%
set "PUB_EXIT=!ERRORLEVEL!"
if not "!PUB_EXIT!"=="0" exit /b !PUB_EXIT!

if not exist "%PUBLISH_DIR%\Vaultee.exe" exit /b 1
if exist "%PUBLISH_DIR%\*.dll" (
    echo ERROR: Unexpected .dll files found in single-file publish output for %TARGET_EXE%.
    exit /b 1
)

copy /Y "%PUBLISH_DIR%\Vaultee.exe" "build\%TARGET_EXE%" >nul
set "COPY_EXIT=!ERRORLEVEL!"
if not "!COPY_EXIT!"=="0" exit /b !COPY_EXIT!

if "%VAULTEE_SIGN%"=="1" (
    echo Signing build\%TARGET_EXE% with Microsoft Azure Artifact Signing...
    powershell -NoProfile -ExecutionPolicy Bypass -File "CLIENT\deployment\Publish-Signed.ps1" -ExecutablePath "%CD%\build\%TARGET_EXE%"
    set "SIGN_EXIT=!ERRORLEVEL!"
    if not "!SIGN_EXIT!"=="0" exit /b !SIGN_EXIT!
)
exit /b 0

:failed
popd
echo ERROR: Vaultee build, copy, or signing failed.
echo If Vaultee is running, close it before rebuilding.
exit /b !BUILD_EXIT!

:usage
echo Usage: build.bat [--all] [--net10] [--sign] [--no-restore]
exit /b 2
