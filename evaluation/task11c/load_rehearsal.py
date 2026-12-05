"""Load-only rehearsal on TEST: can every input object of the arms be built? Nothing is classified, chosen or sent.

Built with the frozen arm code: the 16 programs, the view of the 120 functions, the request bodies of A2 and A3 (both
seeds), and for the 48 questions the function map, the first menu and the first request of N2.

 - No A0 rule runs. nav.Map labels functions with a0_rules.classify; here a stub returns no label, and the real function
   is replaced by one that raises. So the order of map and menu is NOT the order of the real run.
 - No capa, no model. The HTTP function of the client is replaced by one that raises; request bodies are caught before it.
 - No answers are read: only inputs/ and the exports.
 - load_rehearsal.json gets counts, the kind and place of errors, sizes, and one SHA-256 per group of objects.
"""
import hashlib
import json
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'arms'))
sys.dont_write_bytecode = True
import a0_rules  # noqa: E402
import llm  # noqa: E402
import nav  # noqa: E402
import slm  # noqa: E402
from common import Program, read_json, sha256  # noqa: E402

EXPORTS = Path('D:/dacn_task11c/test/export')
# The densest of the 165 recorded DEV calls had 2.31 characters per token. The check uses 2.0; the estimate for 1.5 is
# recorded beside it, without being an error. The answer format counts as prompt text, which it is not.
CHARS_PER_TOKEN, STRICTER = 2.0, 1.5


def forbidden(*a, **kw):
    raise RuntimeError('not allowed in the load rehearsal')


a0_rules.classify = forbidden
llm._open = forbidden
nav.a0_rules = types.SimpleNamespace(classify=lambda view: {'labels': []})


class Caught(Exception):
    """Carries a request body out of the client instead of sending it."""


def catch(path, body, timeout):
    raise Caught(body)


def body_of(function, *args):
    try:
        function(*args, opener=catch)
    except Caught as e:
        return e.args[0]
    raise RuntimeError('no request was built')


class Group:
    def __init__(self):
        self.n, self.digest = 0, hashlib.sha256()

    def add(self, value):
        self.n += 1
        self.digest.update(json.dumps(value, sort_keys=True, ensure_ascii=False).encode() + b'\n')


def main():
    config, labels_md = read_json(HERE / 'arms/config.json'), (HERE / 'inputs/LABELS.md').read_text(encoding='utf-8')
    c, c_nav = config['slm'], {**config['slm'], **config['nav']}
    rows = lambda name: [r for r in read_json(HERE / 'inputs' / name) if r['split'] == 'TEST']
    groups = {k: Group() for k in ('exports', 'views', 'requests_A2', 'requests_A3', 'maps', 'menus', 'first_requests_N2')}
    errors, programs, nulls, total, largest = [], {}, [], 0, {}

    def tried(kind, where, function):
        try:
            return function()
        except Exception as e:                        # type and place only: a message could quote program content
            errors.append({'kind': kind, 'where': where, 'error': type(e).__name__})

    def tokens(arm, body, answers):
        """Upper estimate of prompt and answers; a repair call carries the first answer (and the repair text) as well."""
        sent = sum(len(m['content']) for m in body['messages']) + len(json.dumps(body['format']))
        need, strict = [round(sent / x) + answers * body['options']['num_predict'] + 300 for x in (CHARS_PER_TOKEN, STRICTER)]
        old = largest.setdefault(arm, {'estimate': 0, 'estimate_at_1.5': 0})
        largest[arm] = {'estimate': max(old['estimate'], need), 'estimate_at_1.5': max(old['estimate_at_1.5'], strict)}
        if need > body['options']['num_ctx']:
            errors.append({'kind': 'num_ctx', 'where': arm, 'error': 'estimate %d of %d' % (need, body['options']['num_ctx'])})

    for p in rows('programs.json'):
        path = EXPORTS / (p['id'] + '.json')
        data = read_json(path)
        if sha256(path.read_bytes()) != p['export_sha256']:
            errors.append({'kind': 'export', 'where': p['id'], 'error': 'wrong hash'})
        for f in data['functions']:
            total += 1
            bad = [k for k in ('apis', 'strings', 'callers', 'callees') if not isinstance(f[k], list) or not all(isinstance(x, str) for x in f[k])]
            bad += ['size'] if type(f['size']) is not int else []
            bad += ['address'] if not isinstance(f['address'], str) else []
            bad += ['pseudocode'] if not isinstance(f['pseudocode'], (str, type(None))) or (f['pseudocode'] is None) != (not f['decompiled']) else []
            errors += [{'kind': 'type', 'where': p['id'] + ' ' + str(f['address']), 'error': k} for k in bad]
            if f['pseudocode'] is None:
                nulls.append(p['id'] + ' ' + f['address'])
        programs[p['id']] = tried('load', p['id'], lambda: Program(path))
        if programs[p['id']]:
            groups['exports'].add([p['id'], programs[p['id']].export_sha256, len(data['functions'])])
    for i in rows('functions.json'):
        view = tried('view', i['id'], lambda: programs[i['program']].view(i['address']))
        if view is None:
            continue
        groups['views'].add([i['id'], view])
        if not view['code']:
            errors.append({'kind': 'view', 'where': i['id'], 'error': 'no code'})
        for arm, with_code in (('A2', False), ('A3', True)):
            for seed in config['seeds']:
                body = tried('request_' + arm, i['id'], lambda: body_of(lambda **kw: slm.run(view, with_code, labels_md, c, seed, **kw)))
                if body:
                    groups['requests_' + arm].add([i['id'], body])
                    tokens(arm, body, 2)
    for q in rows('questions.json'):
        m = tried('map', q['id'], lambda: nav.Map(programs[q['program']], q['question']))
        if m is None:
            continue
        groups['maps'].add([q['id'], m.order, m.score, m.part_score, sorted(m.runtime), m.handle])
        menu = nav.Menu(m, c_nav['menu_size'], c_nav['menu_near'], c_nav['lookup_size'])
        options = tried('menu', q['id'], lambda: menu.functions(m.mandatory(), []))
        if options is not None:
            groups['menus'].add([q['id'], options])
            if not options:
                errors.append({'kind': 'menu', 'where': q['id'], 'error': 'empty'})
        body = tried('request_N2', q['id'], lambda: body_of(lambda **kw: nav.run_n2(m, c_nav, config['seeds'][0], **kw)))
        if body and options:
            groups['first_requests_N2'].add([q['id'], body])
            tokens('N2 first step', body, 2)
            # later steps: of the steps before the last one, k were lookups (notes, 15 more menu entries each) and the rest opens;
            # the open functions are those with the longest code, the menu has the longest lines of the program
            size = lambda a: -len(m.program.by_address[a]['pseudocode'] or '')
            longest, wide = sorted(m.f, key=lambda a: (size(a), a)), sorted(m.f, key=lambda a: (-len(m.line(a)), a))
            actions = ['QUERY_STRINGS', 'QUERY_IMPORTS', 'SHOW_CALLERS(%s)' % m.handle[longest[0]]]
            for k in range(nav.STEPS):
                notes = [l for x in actions[:k] for l in tried('lookup', q['id'], lambda: nav.lookup(m, x, c_nav['lookup_size'])[0]) or ()]
                last = tried('request_N2', q['id'], lambda: nav.messages_n2(m, wide[:c_nav['menu_size'] + k * c_nav['lookup_size']],
                                                                           longest[:nav.MANDATORY + nav.STEPS - 1 - k], notes, nav.STEPS - 1, c_nav))
                if last:
                    tokens('N2 worst last step, %d lookups' % k, {**body, 'messages': last}, 2)
    result = {'schema': 'task11c.load_rehearsal/1', 'arms': {k: sha256((HERE / 'arms' / k).read_bytes()) for k in read_json(HERE / 'arms_freeze_2.json')},
              'counts': {k: g.n for k, g in groups.items()}, 'functions_in_exports': total, 'null_pseudocode': nulls,
              'sha256': {k: g.digest.hexdigest() for k, g in groups.items()}, 'num_ctx': c['num_ctx'], 'chars_per_token': CHARS_PER_TOKEN,
              'largest_token_estimate': largest, 'errors': errors}
    (HERE / 'load_rehearsal.json').write_text(json.dumps(result, indent=1) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({k: v for k, v in result.items() if k not in ('arms', 'sha256')}, indent=1)[:3500])


if __name__ == '__main__':
    main()
