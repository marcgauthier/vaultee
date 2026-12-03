@echo off
rem Vaultee development lab launcher: disposable browser profile with the
rem unpacked prototype extension, dev native-messaging relay + registration,
rem and the dev desktop build. Run unelevated. See "run.bat --help".
setlocal
pushd "%~dp0" || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "BROWSER-EXTENSION\dev\Start-DevLab.ps1" %*
set "DEVLAB_EXIT=%ERRORLEVEL%"
popd
exit /b %DEVLAB_EXIT%
