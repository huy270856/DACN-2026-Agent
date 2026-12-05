"""Run Ghidra headless over stripped binaries and write one function JSON per program. Never executes a target."""
import argparse
import json
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build import ROOT
from pe import sha256

GHIDRA = Path(os.environ.get('DACN_11C_GHIDRA', 'C:/dacn-tools/ghidra_x/ghidra_12.1.4_PUBLIC'))
JDK = Path(os.environ.get('DACN_11C_JDK', 'C:/dacn-tools/jdk_x/jdk-21.0.13+9'))
SCRIPTS = Path(__file__).resolve().parent / 'ghidra'
ANALYSIS_TIMEOUT, DECOMPILE_TIMEOUT = 900, 60


def export(binary, out, work):
    """The binary is imported under the neutral name target.exe."""
    stage = work / binary.stem
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    shutil.copyfile(binary, stage / 'target.exe')
    result = stage / 'functions.json'
    env = dict(os.environ, JAVA_HOME=str(JDK), PATH=str(JDK / 'bin') + os.pathsep + os.environ['PATH'],
               GHIDRA_HEADLESS_JAVA_OPTIONS='-Dapplication.settingsdir=%s -Dapplication.cachedir=%s'
               % ((stage / 'settings').as_posix(), (stage / 'cache').as_posix()))
    cmd = [GHIDRA / 'support' / 'analyzeHeadless.bat', stage, 'p', '-import', stage / 'target.exe', '-scriptPath', SCRIPTS,
           '-postScript', 'ExportFunctions.java', result, DECOMPILE_TIMEOUT, '-analysisTimeoutPerFile', ANALYSIS_TIMEOUT,
           '-max-cpu', 2, '-log', stage / 'ghidra.log', '-deleteProject']
    p = subprocess.run([str(c) for c in cmd], env=env, capture_output=True, text=True, errors='replace', timeout=3600)
    if p.returncode or not result.exists():
        raise RuntimeError('Ghidra failed for %s: %s' % (binary.name, (p.stdout + p.stderr)[-3000:]))
    data = json.loads(result.read_text(encoding='utf-8'))
    if data['binary_sha256'] != sha256(binary) or data['analysis_timed_out']:
        raise RuntimeError('Ghidra result not usable for %s' % binary.name)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(result, out / (binary.stem + '.json'))
    return len(data['functions'])


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build', type=Path, default=ROOT / 'build')
    ap.add_argument('--out', type=Path, default=ROOT / 'export')
    ap.add_argument('--only', nargs='*')
    ap.add_argument('--jobs', type=int, default=5)
    a = ap.parse_args()
    bins = [b for b in sorted((a.build / 'stripped').glob('*.exe')) if not a.only or b.stem in a.only]
    with ThreadPoolExecutor(a.jobs) as pool:
        for b, n in zip(bins, pool.map(lambda b: export(b, a.out, ROOT / 'ghidra'), bins)):
            print(b.stem, n)
