@echo off
rem TASK 13B: setup for a new machine. Usage: setup.cmd [path\to\model_lightgbm.txt]
setlocal
rem Resolve the model path against the caller's folder BEFORE pushd (review L1).
set "MODEL_SRC=%~f1"
pushd "%~dp0"
set "PYTHONIOENCODING=utf-8"
where py >nul 2>nul
if errorlevel 1 goto python_fallback
py -3.12 -c "import sys" >nul 2>nul
if errorlevel 1 goto no_python
py -3.12 -m venv .venv
goto venv_created
:python_fallback
python -c "import sys; sys.exit(sys.version_info[:2] != (3, 12))" >nul 2>nul
if errorlevel 1 goto no_python
python -m venv .venv
:venv_created
if errorlevel 1 goto no_venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto no_packages
if "%~1"=="" goto check_model
.venv\Scripts\python.exe -m dacn.install_model "%MODEL_SRC%"
if errorlevel 1 goto bad_model
:check_model
if not exist research\independent_static_ml\artifacts\model_lightgbm.txt goto no_model
rem The analyzers currently run under the base Python (D6 uses sys._base_executable); check it too.
.venv\Scripts\python.exe -c "import sys, subprocess; sys.exit(subprocess.call([sys._base_executable, '-I', '-c', 'import jsonschema, numpy, lightgbm, lief']))" >nul 2>nul
if errorlevel 1 goto base_missing
.venv\Scripts\python.exe -m unittest -v
if errorlevel 1 goto tests_failed
echo Cai dat xong va test deu dat. Xem README.md de biet cach chay.
popd
exit /b 0
:no_python
echo LOI: khong tim thay Python 3.12. Hay cai Python 3.12 tu python.org roi chay lai setup.cmd.
goto failed
:no_venv
echo LOI: khong tao duoc moi truong .venv. Xem thong bao loi o tren.
goto failed
:no_packages
echo LOI: khong cai duoc thu vien trong requirements.txt. Kiem tra ket noi mang roi chay lai.
goto failed
:bad_model
echo LOI: file model khong dung hoac SHA-256 khong khop manifest. Model KHONG duoc cai.
goto failed
:no_model
echo THIEU MODEL: chua co research\independent_static_ml\artifacts\model_lightgbm.txt.
echo Hay lay file model nhom chia se ^(ngoai Git^) roi chay: setup.cmd duong\dan\toi\model_lightgbm.txt
echo Khong co model thi moi file se hien "Loi quet".
goto failed
:base_missing
echo LOI: Python goc chua co cac thu vien phan tich ^(jsonschema, numpy, lightgbm, lief^).
echo Ban hien tai chay bo phan tich bang Python goc, nen hay cai them: py -3.12 -m pip install -r requirements.txt
goto failed
:tests_failed
echo LOI: co test khong dat. Xem thong bao loi o tren.
goto failed
:failed
echo Cai dat CHUA xong.
popd
exit /b 1
