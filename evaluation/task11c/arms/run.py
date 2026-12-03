"""Runner for TASK 11C step 4. Paths are arguments, so it works on programs it has never seen.

  run.py 1a --arm A0|A1|A2|A3 --items functions.json --export DIR --stripped DIR --labels-md LABELS.md --out DIR
  run.py 1b --arm N0|N1|N2    --items questions.json --export DIR --out DIR
  run.py freeze --write FILE          hashes of code, prompts, mapping, config

Rules
 - Only id/program/address (1a) or id/program/question (1b) are read from the items file; answer fields are dropped.
 - One result file per (item, seed), written atomically, never overwritten. Starting again continues with what is missing.
 - One attempt per run. A run that produced a result, good or FAILED, is final.
 - An infrastructure abort (connection error, HTTP 5xx, incomplete reply, wrong digest, killed process) leaves no result.
   The same run is started again from its first call with the same inputs. Every start is logged in attempts.jsonl.
   After `max_infrastructure_restarts` starts of one run, or a failed server check, the batch stops.
 - The out folder keeps the hashes of code and config of its first start; with other hashes the runner refuses to continue.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import a0_rules  # noqa: E402
import a1_capa  # noqa: E402
import llm  # noqa: E402
import nav  # noqa: E402
import slm  # noqa: E402
from common import Program, load_items, read_json, sha256, write_json  # noqa: E402

HERE = Path(__file__).parent
FROZEN = ('common.py', 'a0_rules.py', 'a1_capa.py', 'build_capa_mapping.py', 'capa_mapping.json', 'llm.py', 'slm.py', 'nav.py', 'run.py', 'config.json', 'capa_requirements.txt',
          'prompts/label_system.txt', 'prompts/label_task.txt', 'prompts/nav_system.txt')


def hashes():
    return {n: sha256((HERE / n).read_bytes()) for n in FROZEN}


def server(out, config):
    version = llm.server_identity(config['slm']['model'], config['slm']['digest'])
    if version != config['pins']['ollama_version']:
        raise SystemExit('Ollama is %s, pinned %s' % (version, config['pins']['ollama_version']))
    write_json(Path(out) / 'server.json', {'version': version, 'digest': config['slm']['digest']})


def claim_folder(out, inputs):
    """First start writes the manifest; later starts must match it exactly."""
    manifest = {'code': hashes(), 'inputs': inputs}
    path = Path(out) / 'manifest.json'
    if path.exists():
        if read_json(path) != manifest:
            raise SystemExit('%s was started with other code, config or inputs; use a new folder' % out)
    else:
        write_json(path, manifest)


def one_run(out, name, limit, function):
    """Result of a finished run, or the result of running it now under the one-attempt rule."""
    path = Path(out) / 'runs' / (name + '.json')
    if path.exists():
        return read_json(path)
    log = Path(out) / 'attempts.jsonl'
    starts = sum(json.loads(l)['run'] == name for l in log.read_text(encoding='utf-8').splitlines()) if log.exists() else 0
    while True:
        if starts >= limit:
            raise SystemExit('%s: %d starts without a result, stopped' % (name, starts))
        starts += 1
        with open(log, 'a', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps({'run': name, 'start': starts, 'time': time.strftime('%Y-%m-%dT%H:%M:%S')}) + '\n')
        try:
            record = function()
        except llm.InfrastructureError as e:
            with open(Path(out) / 'aborts.jsonl', 'a', encoding='utf-8', newline='\n') as f:
                f.write(json.dumps({'run': name, 'start': starts, 'error': str(e)[:2000]}) + '\n')
            continue
        write_json(path, record)
        return record


def run_1a(a, config):
    items = load_items(a.items)
    programs = {p: Program(Path(a.export) / (p + '.json')) for p in sorted({i['program'] for i in items})}
    inputs = {'items': sha256(json.dumps(items, sort_keys=True)), 'export': {p: v.export_sha256 for p, v in programs.items()},
              'labels_md': sha256(Path(a.labels_md).read_bytes()), 'arm': a.arm}
    claim_folder(a.out, inputs)
    results = {}
    if a.arm == 'A0':
        for i in items:
            view = programs[i['program']].view(i['address'])
            r = one_run(a.out, i['id'], 1, lambda: {'status': 'OK', 'address': i['address'], **a0_rules.classify(view)})
            results[i['id']] = {'all': {'status': 'OK', 'labels': r['labels']}}
    elif a.arm == 'A1':
        c, mapping = config['capa'], a1_capa.load_mapping(HERE / 'capa_mapping.json')
        for folder, pin in ((c['rules'], 'capa_rules_commit'), (c['sigs'], 'capa_sigs_commit')):
            git = ['git', '-C', folder]
            if subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() != config['pins'][pin] or subprocess.check_output(git + ['status', '--porcelain']):
                raise SystemExit('%s is not the clean pinned commit' % folder)
        for p, program in programs.items():
            exe = Path(a.stripped) / (p + '.exe')
            if sha256(exe.read_bytes()) != program.binary_sha256:
                raise SystemExit('%s is not the file of the export' % exe)
            path = Path(a.out) / 'capa' / (p + '.json')
            record = read_json(path) if path.exists() else a1_capa.run_capa(c['python'], c['rules'], c['sigs'], exe, path, c['timeout_seconds'])
            for k, r in a1_capa.classify([i for i in items if i['program'] == p], record, program.functions, mapping).items():
                one_run(a.out, k, 1, lambda: r)
                results[k] = {'all': {'status': 'OK', 'labels': r['labels']}}
    else:
        c = config['slm']
        server(a.out, config)
        labels_md = Path(a.labels_md).read_text(encoding='utf-8')
        for seed in config['seeds']:
            for i in items:
                view = programs[i['program']].view(i['address'])
                r = one_run(a.out, '%s_%s' % (i['id'], seed), config['max_infrastructure_restarts'], lambda: slm.run(view, a.arm == 'A3', labels_md, c, seed))
                results.setdefault(i['id'], {})[str(seed)] = slm.to_result(r, view['code'])
    write_json(Path(a.out) / ('results_%s.json' % a.arm), results)


def run_1b(a, config):
    items = load_items(a.items, ('id', 'program', 'question'))
    programs = {p: Program(Path(a.export) / (p + '.json')) for p in sorted({i['program'] for i in items})}
    claim_folder(a.out, {'items': sha256(json.dumps(items, sort_keys=True)), 'export': {p: v.export_sha256 for p, v in programs.items()}, 'arm': a.arm})
    c = {**config['slm'], **config['nav']}
    if a.arm == 'N2':
        server(a.out, config)
    results = {}
    for i in items:
        m = nav.Map(programs[i['program']], i['question'])
        if a.arm == 'N0':
            r = one_run(a.out, i['id'], 1, lambda: {'status': 'OK', 'opened': nav.run_n0(m)})
            results[i['id']] = {'all': nav.to_result(r)}
        elif a.arm == 'N1':
            results[i['id']] = one_run(a.out, i['id'], 1, lambda: nav.draws_n1(m, c, config['n1_draws'], config['n1_seed'], i['id']))
        else:
            for seed in config['seeds']:
                r = one_run(a.out, '%s_%s' % (i['id'], seed), config['max_infrastructure_restarts'], lambda: nav.run_n2(m, c, seed))
                results.setdefault(i['id'], {})[str(seed)] = nav.to_result(r)
    write_json(Path(a.out) / ('results_%s.json' % a.arm), results)


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest='what', required=True)
    for what, arms in (('1a', ('A0', 'A1', 'A2', 'A3')), ('1b', ('N0', 'N1', 'N2'))):
        q = s.add_parser(what)
        q.add_argument('--arm', choices=arms, required=True)
        for name in ('items', 'export', 'out') + (('stripped', 'labels-md') if what == '1a' else ()):
            q.add_argument('--' + name, required=True)
    s.add_parser('freeze').add_argument('--write', required=True)
    a = p.parse_args()
    if a.what == 'freeze':
        return write_json(a.write, hashes())
    config = read_json(HERE / 'config.json')
    (run_1a if a.what == '1a' else run_1b)(a, config)


if __name__ == '__main__':
    main()
