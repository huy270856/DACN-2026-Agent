"""Time of the function map, N0 and N1 on a synthetic program of 1,100 functions, built by repeating DEV exports.

No TEST file is read and no choice is printed or kept.
"""
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'arms'))
import nav  # noqa: E402
from common import Program, read_json  # noqa: E402

DEV = Path('D:/dacn_task11c/dev/export')


def synthetic(count=1100):
    sources, out, shift = [read_json(p)['functions'] for p in sorted(DEV.glob('*.json'))], [], 0
    sources = [[f for f in fs if '_set_app_type' not in f['apis']] for fs in sources]
    while len(out) < count:
        for fs in sources:
            shift += 0x100000
            move = lambda a: hex(int(a, 16) + shift)
            out += [{**f, 'address': move(f['address']), 'callers': [move(a) for a in f['callers']], 'callees': [move(a) for a in f['callees']]} for f in fs]
    return {'binary_sha256': 'synthetic', 'functions': out[:count]}


if __name__ == '__main__':
    config = read_json(HERE / 'arms' / 'config.json')
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / 'p.json'
        path.write_text(json.dumps(synthetic()), encoding='utf-8')
        clock = [time.perf_counter()]
        program = Program(path)
        clock.append(time.perf_counter())
        m = nav.Map(program, 'How is a record stored, and how is it checked when it is loaded again?')
        clock.append(time.perf_counter())
        nav.run_n0(m)
        clock.append(time.perf_counter())
        nav.draws_n1(m, {**config['slm'], **config['nav']}, 20, 1, 'q')
        clock.append(time.perf_counter())
    load, build, n0, n1 = [b - a for a, b in zip(clock, clock[1:])]
    print('%d functions: load %.2f s, map and ranking %.2f s, N0 %.3f s, N1 %.1f s per 1000 draws' % (len(program.functions), load, build, n0, n1 * 50))
