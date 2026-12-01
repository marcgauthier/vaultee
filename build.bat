@echo off
setlocal

if not "%~2"=="" goto usage
if not "%~1"=="" if /i not "%~1"=="--no-restore" goto usage

where dotnet >nul 2>&1
if errorlevel 1 (
    echo ERROR: Install the .NET SDK to build Vaultee.
    exit /b 1
)

pushd "%~dp0"
if errorlevel 1 exit /b 1

set "ARCH=%PROCESSOR_ARCHITECTURE%"
if not "%PROCESSOR_ARCHITEW6432%"=="" set "ARCH=%PROCESSOR_ARCHITEW6432%"
set "RID=win-x64"
if /i "%ARCH%"=="ARM64" set "RID=win-arm64"
if /i "%ARCH%"=="x86" set "RID=win-x86"

set "PUBLISH_DIR=CLIENT\src\Vaultee\bin\Release\net8.0-windows\%RID%\publish"
if exist "%PUBLISH_DIR%\" rmdir /s /q "%PUBLISH_DIR%"
if errorlevel 1 (
    set "BUILD_EXIT=1"
    goto failed
)

dotnet publish "CLIENT\src\Vaultee\Vaultee.csproj" --configuration Release --runtime %RID% --self-contained false -p:PublishSingleFile=true -p:CopyOutputSymbolsToPublishDirectory=false -p:DebugType=none --output "%PUBLISH_DIR%" --nologo %1
set "BUILD_EXIT=%ERRORLEVEL%"
if not "%BUILD_EXIT%"=="0" goto failed

if not exist "%PUBLISH_DIR%\Vaultee.exe" (
    set "BUILD_EXIT=1"
    goto failed
)
if exist "%PUBLISH_DIR%\*.dll" (
    echo ERROR: Unexpected .dll files found in single-file publish output.
    set "BUILD_EXIT=1"
    goto failed
)

if not exist "build\" mkdir "build"
if errorlevel 1 (
    set "BUILD_EXIT=1"
    goto failed
)

copy /Y "%PUBLISH_DIR%\Vaultee.exe" "build\Vaultee.exe" >nul
set "BUILD_EXIT=%ERRORLEVEL%"
if not "%BUILD_EXIT%"=="0" goto failed

for %%F in ("build\*") do (
    if /i not "%%~nxF"=="Vaultee.exe" (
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
echo Vaultee built successfully: "%~dp0build\Vaultee.exe"
exit /b 0

:failed
popd
echo ERROR: Vaultee build or output copy failed.
echo If Vaultee is running, close it before rebuilding.
exit /b %BUILD_EXIT%

:usage
echo Usage: build.bat [--no-restore]
exit /b 2
