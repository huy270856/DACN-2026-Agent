@echo off
setlocal
pushd "%~dp0"
if not exist .venv\Scripts\python.exe goto missing
.venv\Scripts\python.exe -m dacn.launcher
set "DACN_EXIT=%ERRORLEVEL%"
popd
exit /b %DACN_EXIT%
:missing
echo Chua cai dat. Hay chay setup.cmd voi file model nhom chia se, roi mo start.cmd.
pause
popd
exit /b 1
