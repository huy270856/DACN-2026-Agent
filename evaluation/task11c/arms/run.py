"""Runner for TASK 11C step 4. Paths are arguments, so it works on programs it has never seen.

  run.py 1a --arm A0|A1|A2|A3 --items functions.json --export DIR --stripped DIR --labels-md LABELS.md --out DIR
  run.py 1b --arm N0|N1|N2    --items questions.json --export DIR --out DIR
  run.py freeze --write FILE          hashes of code, prompts, mapping, config

Rules
 - Only id/program/address (1a) or id/program/question (1b) are read from the items file; answer fields are dropped.
 - One result file per (item, seed), written atomically, never overwritten. Starting again continues with what is missing.
 - One attempt per run. A run that produced a result, good or FAILED, is final.
 - An infrastructure abort of an SLM run (connection error, HTTP 5xx, incomplete reply, killed process) leaves no result. The same
   run is started again from its first call with the same inputs. Every start is logged in attempts.jsonl.
 - The server (version and model digest) is checked before every start of an SLM run. Another version or digest stops the batch at once.
   If the server does not answer, it is asked every 10 s for at most 10 minutes; then the batch stops WITHOUT using a start, and the
   same command continues later.
 - After an abort the server is checked at once, and aborts.jsonl gets the cause. SERVER_HEALTHY: the server answered this first check;
   the start counts. OUTAGE (no answer) and WRONG_SERVER (other version or digest): the start does not count, however often it happens.
   A start without result and without abort line (killed runner) counts.
 - `max_infrastructure_restarts` counted starts of one SLM run without a result are final: the batch is BLOCKED and the same command
   does not continue it.
 - Deterministic work (A0, A1, N0, N1, one capa run per program, the function map of N2) has the same number of starts; here any
   exception and any killed process is such an abort. After the last start the unit gets a terminal record: status FAILED, reason
   ARM_EXCEPTION, CAPA_FAILED or CAPA_TIMEOUT, and the error text. The batch then goes on.
 - The scorer knows no FAILED. In the results file a terminal failure is INVALID_OUTPUT (TIMEOUT for CAPA_TIMEOUT) with `reason` and
   `error` beside it: wrong, in the denominator, no label claimed. For N1 it is 1,000 draws that open nothing real (rate 0).
 - A1: capa_programs.json reports per program whether capa ran, how often it was started, and which items it found no function or no rule for.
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
POLL_SECONDS, WAIT_SECONDS = 10, 600
FROZEN = ('common.py', 'a0_rules.py', 'a1_capa.py', 'build_capa_mapping.py', 'capa_mapping.json', 'llm.py', 'slm.py', 'nav.py', 'run.py', 'config.json', 'capa_requirements.txt',
          'prompts/label_system.txt', 'prompts/label_task.txt', 'prompts/nav_system.txt')


def hashes():
    return {n: sha256((HERE / n).read_bytes()) for n in FROZEN}


class WrongServer(SystemExit):
    """The server answers, but it is not the pinned version or model. Stops the batch at once."""


def server_error(config):
    """None if the pinned server answers, the error text if nothing usable answers; WrongServer for another version or digest."""
    try:
        version = llm.server_identity(config['slm']['model'], config['slm']['digest'])
    except llm.InfrastructureError as e:
        if e.__cause__ is None:             # the server did answer: the digest is not the pinned one
            raise WrongServer(str(e)) from e
        return str(e)
    if version != config['pins']['ollama_version']:
        raise WrongServer('Ollama is %s, pinned %s' % (version, config['pins']['ollama_version']))
    return None


def wait_for_server(config):
    """Returns when the pinned server answers; stops the batch after WAIT_SECONDS. Never uses a start."""
    end = time.monotonic() + WAIT_SECONDS
    while True:
        error = server_error(config)
        if error is None:
            return
        if time.monotonic() >= end:
            raise SystemExit('the server did not answer for %d s (%s); no start was used, the same command continues later' % (WAIT_SECONDS, error))
        time.sleep(POLL_SECONDS)


def server(out, config):
    wait_for_server(config)
    write_json(Path(out) / 'server.json', {'version': config['pins']['ollama_version'], 'digest': config['slm']['digest']})


def claim_folder(out, inputs):
    """First start writes the manifest; later starts must match it exactly."""
    manifest = {'code': hashes(), 'inputs': inputs}
    path = Path(out) / 'manifest.json'
    if path.exists():
        if read_json(path) != manifest:
            raise SystemExit('%s was started with other code, config or inputs; use a new folder' % out)
    else:
        write_json(path, manifest)


def starts_of(out, name):
    log = Path(out) / 'attempts.jsonl'
    return log.read_text(encoding='utf-8').count('{"run": %s,' % json.dumps(name)) if log.exists() else 0


def uncounted(out, name):
    """Starts that ended because the pinned server was not there."""
    log = Path(out) / 'aborts.jsonl'
    text = log.read_text(encoding='utf-8') if log.exists() else ''
    return sum(text.count('{"run": %s, "cause": "%s",' % (json.dumps(name), c)) for c in ('OUTAGE', 'WRONG_SERVER'))


def log_abort(out, name, cause, start, error):
    with open(Path(out) / 'aborts.jsonl', 'a', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps({'run': name, 'cause': cause, 'start': start, 'time': time.strftime('%Y-%m-%dT%H:%M:%S'), 'error': error[:2000]}) + '\n')


def one_run(out, name, limit, function, deterministic=False, config=None):
    """Result of a finished run, or the result of running it now under the one-attempt rule.

    deterministic=True: any exception is an abort, and after the last start a terminal FAILED record is written.
    Otherwise it is an SLM run: `config` holds the pins of the server, which is checked around every start.
    """
    path = Path(out) / 'runs' / (name + '.json')
    if path.exists():
        return read_json(path)
    log, starts = Path(out) / 'attempts.jsonl', starts_of(out, name)
    reason, error = 'ARM_EXCEPTION', 'the process ended %d times without a result' % starts
    while True:
        if starts >= limit and deterministic:
            record = {'status': 'FAILED', 'reason': reason, 'error': error[:4000], 'starts': starts}
            write_json(path, record)
            return record
        if not deterministic:
            if starts - uncounted(out, name) >= limit:
                raise SystemExit('BLOCKED: %s has %d counted starts without a result' % (name, starts - uncounted(out, name)))
            wait_for_server(config)
        starts += 1
        with open(log, 'a', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps({'run': name, 'start': starts, 'time': time.strftime('%Y-%m-%dT%H:%M:%S')}) + '\n')
        try:
            record = function()
        except Exception as e:
            if not deterministic and not isinstance(e, llm.InfrastructureError):
                raise
            reason, error = e.reason if isinstance(e, a1_capa.CapaFailure) else 'ARM_EXCEPTION', '%s: %s' % (type(e).__name__, e)
            cause = reason
            if not deterministic:
                try:
                    cause = 'OUTAGE' if server_error(config) else 'SERVER_HEALTHY'
                except WrongServer:
                    log_abort(out, name, 'WRONG_SERVER', starts, error)
                    raise
            log_abort(out, name, cause, starts, error)
            continue
        write_json(path, record)
        return record


def failed(record, **payload):
    """Terminal failure of deterministic work in words the scorer accepts."""
    return {'status': 'TIMEOUT' if record['reason'] == 'CAPA_TIMEOUT' else 'INVALID_OUTPUT', **payload, 'reason': record['reason'], 'error': record['error']}


def a1_program(a, config, p, program, items, mapping):
    """One capa run for the program, then its items. Returns (results, report of the program)."""
    c, limit, exe = config['capa'], config['max_infrastructure_restarts'], Path(a.stripped) / (p + '.exe')
    capa = one_run(a.out, 'capa_' + p, limit, lambda: a1_capa.run_capa(c['python'], c['rules'], c['sigs'], exe, c['timeout_seconds']), True)
    results = {}
    report = {'status': capa['status'], 'starts': starts_of(a.out, 'capa_' + p), 'items': len(items)}
    if capa['status'] != 'OK':
        report.update(reason=capa['reason'], error=capa['error'])
        return {i['id']: {'all': failed(capa, labels=[])} for i in items}, report
    report.update(seconds=capa['seconds'], functions=len(capa['capa']['meta']['analysis']['feature_counts']['functions']),
                  items_not_found=[], items_without_rule=[], items_failed=[])
    for i in items:
        r = one_run(a.out, i['id'], limit, lambda: {'status': 'OK', **a1_capa.classify([i], capa, program.functions, mapping)[i['id']]}, True)
        results[i['id']] = {'all': {'status': 'OK', 'labels': r['labels']} if r['status'] == 'OK' else failed(r, labels=[])}
        kind = 'items_failed' if r['status'] != 'OK' else 'items_not_found' if r['note'] else None if r['rules'] else 'items_without_rule'
        if kind:
            report[kind].append(i['id'])
    return results, report


def run_1a(a, config):
    items = load_items(a.items)
    programs = {p: Program(Path(a.export) / (p + '.json')) for p in sorted({i['program'] for i in items})}
    inputs = {'items': sha256(json.dumps(items, sort_keys=True)), 'export': {p: v.export_sha256 for p, v in programs.items()},
              'labels_md': sha256(Path(a.labels_md).read_bytes()), 'arm': a.arm}
    claim_folder(a.out, inputs)
    results = {}
    if a.arm == 'A0':
        for i in items:
            r = one_run(a.out, i['id'], config['max_infrastructure_restarts'],
                        lambda: {'status': 'OK', 'address': i['address'], **a0_rules.classify(programs[i['program']].view(i['address']))}, True)
            results[i['id']] = {'all': {'status': 'OK', 'labels': r['labels']} if r['status'] == 'OK' else failed(r, labels=[])}
    elif a.arm == 'A1':
        c, mapping = config['capa'], a1_capa.load_mapping(HERE / 'capa_mapping.json')
        for folder, pin in ((c['rules'], 'capa_rules_commit'), (c['sigs'], 'capa_sigs_commit')):
            git = ['git', '-C', folder]
            if subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() != config['pins'][pin] or subprocess.check_output(git + ['status', '--porcelain']):
                raise SystemExit('%s is not the clean pinned commit' % folder)
        report = {}
        for p, program in programs.items():
            exe = Path(a.stripped) / (p + '.exe')
            if sha256(exe.read_bytes()) != program.binary_sha256:
                raise SystemExit('%s is not the file of the export' % exe)
            got, report[p] = a1_program(a, config, p, program, [i for i in items if i['program'] == p], mapping)
            results.update(got)
        write_json(Path(a.out) / 'capa_programs.json', report)
    else:
        c = config['slm']
        server(a.out, config)
        labels_md = Path(a.labels_md).read_text(encoding='utf-8')
        for seed in config['seeds']:
            for i in items:
                view = programs[i['program']].view(i['address'])
                r = one_run(a.out, '%s_%s' % (i['id'], seed), config['max_infrastructure_restarts'], lambda: slm.run(view, a.arm == 'A3', labels_md, c, seed),
                            config=config)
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
        limit, build = config['max_infrastructure_restarts'], lambda: nav.Map(programs[i['program']], i['question'])
        if a.arm == 'N0':
            r = one_run(a.out, i['id'], limit, lambda: {'status': 'OK', 'opened': nav.run_n0(build())}, True)
            results[i['id']] = {'all': nav.to_result(r) if r['status'] == 'OK' else failed(r, opened=[])}
        elif a.arm == 'N1':
            r = one_run(a.out, i['id'], limit, lambda: {'status': 'OK', 'draws': nav.draws_n1(build(), c, config['n1_draws'], config['n1_seed'], i['id'])}, True)
            results[i['id']] = r['draws'] if r['status'] == 'OK' else [['FAILED'] * nav.MANDATORY] * config['n1_draws']
        else:
            r = one_run(a.out, i['id'] + '_map', limit, lambda: {'status': 'OK', 'mandatory': build().mandatory()}, True)
            if r['status'] != 'OK':
                results[i['id']] = {str(seed): failed(r, opened=[]) for seed in config['seeds']}
                continue
            m = build()
            for seed in config['seeds']:
                r = one_run(a.out, '%s_%s' % (i['id'], seed), config['max_infrastructure_restarts'], lambda: nav.run_n2(m, c, seed), config=config)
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
