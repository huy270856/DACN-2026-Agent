@echo off
rem TASK 13B: setup for a new machine. Usage: setup.cmd [path\to\EMBER2024_PE.model]
rem TASK 16: the default detector is EMBER2024; install_model picks the detector from the file SHA-256.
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
if not exist research\ember2024_detector\artifacts\EMBER2024_PE.model goto no_model
.venv\Scripts\python.exe -B -c "from dacn.investigation import load_model_manifest; load_model_manifest()" >nul 2>nul
if errorlevel 1 goto bad_model
rem TASK 22: optional REA toolchain (Node, rea-agents, Ghidra, JDK; outside Git) for "Xem sau". Checked against
rem investigation_v4\rea_tools_manifest.json. Missing or different: Xem sau reports NOT_AVAILABLE, the app still works.
.venv\Scripts\python.exe -m dacn.install_rea >nul 2>nul
if errorlevel 1 echo CANH BAO: chua co REA/Ghidra/JDK dung manifest; tinh nang Xem sau se bao NOT_AVAILABLE. Cai dat roi chay: .venv\Scripts\python.exe -m dacn.install_rea --help
rem Analyzers run under .venv\Scripts\python.exe -I (execution-control-v1.1); check that it imports them.
.venv\Scripts\python.exe -I -c "import jsonschema, numpy, lightgbm, lief, pefile, signify" >nul 2>nul
if errorlevel 1 goto venv_missing
.venv\Scripts\python.exe -m unittest -v
if errorlevel 1 goto tests_failed
.venv\Scripts\python.exe -B -c "from dacn.web.api import ollama_state; st = ollama_state(); print('CANH BAO: Ollama chua san sang; model cau hinh: ' + str(st.get('model') or 'khong hop le') + ' (van co the quet --fast).') if not (st.get('reachable') and st.get('model_ready')) else None"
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
echo THIEU MODEL: chua co research\ember2024_detector\artifacts\EMBER2024_PE.model.
echo Hay lay file EMBER2024_PE.model ^(ngoai Git, xem research\ember2024_detector\artifacts\model_manifest.json^) roi chay: setup.cmd duong\dan\toi\EMBER2024_PE.model
echo Khong co model thi moi file se hien "Loi quet".
goto failed
:venv_missing
echo LOI: .venv chua nap duoc thu vien phan tich ^(jsonschema, numpy, lightgbm, lief, pefile, signify^). Hay xoa thu muc .venv roi chay lai setup.cmd.
goto failed
:tests_failed
echo LOI: co test khong dat. Xem thong bao loi o tren.
goto failed
:failed
echo Cai dat CHUA xong.
popd
exit /b 1
