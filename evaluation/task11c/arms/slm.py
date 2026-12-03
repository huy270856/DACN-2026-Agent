"""A2 (no code) and A3 (with code). One prompt, one schema; A3 only adds the numbered pseudocode and the line numbers.

The model writes every label itself, in one of two places: next to an imported call ("imports") or for the function's own
computation ("own_work", "own_work_2"). The answer is the union of what it wrote; NONE everywhere is the empty set.
Trusted code checks format and citation range. It never looks at whether a label is plausible.
"""
import json
from pathlib import Path

from common import LABELS
from llm import ask

API_LABELS = LABELS[:5]
OWN_WORK = {'CONVERTED_DATA (DATA_DECODE)': 'DATA_DECODE', 'FOLDED_VALUE (CHECKSUM)': 'CHECKSUM', 'PARSED_TEXT (CONFIG_PARSE)': 'CONFIG_PARSE',
            'MATCH_OUTCOME (PATTERN_MATCH)': 'PATTERN_MATCH', 'NOTHING_OF_THIS (NONE)': 'NONE'}
PROMPTS = Path(__file__).parent / 'prompts'
SYSTEM = (PROMPTS / 'label_system.txt').read_text(encoding='utf-8')
TASK = (PROMPTS / 'label_task.txt').read_text(encoding='utf-8')
IMPORT_LINE = ' With a label, "lines" gives the numbers of the lines with that call; with NONE it is empty.'
OWN_LINE = '\n6. "own_lines" and "own_lines_2": the numbers of one to six lines that show the label of own_work and own_work_2 best; empty for NOTHING_OF_THIS.'


def schema(view, with_code):
    lines = {'type': 'array', 'items': {'type': 'integer'}, 'maxItems': 8}
    entry = {'type': 'object', 'properties': {'name': {'type': 'string', 'enum': view['apis'] or ['none']}, 'label': {'type': 'string', 'enum': list(API_LABELS) + ['NONE']}}, 'required': ['name', 'label']}
    own = {'type': 'string', 'enum': list(OWN_WORK)}
    count = len(view['apis'])
    properties = {'body': {'type': 'string'}, 'delivers': {'type': 'string'}, 'imports': {'type': 'array', 'items': entry, 'minItems': count, 'maxItems': count},
                  'own_work': own, 'own_work_2': own}
    if with_code:
        entry['properties']['lines'] = lines
        entry['required'].append('lines')
        properties.update(own_lines=lines, own_lines_2=lines)
    return {'type': 'object', 'properties': properties, 'required': list(properties)}


def code_lines(view):
    return view['code'].splitlines()


def messages(view, with_code, labels_md):
    one_line = lambda s: json.dumps(s, ensure_ascii=False)
    parts = ['FUNCTION', 'Imported functions it calls: ' + (', '.join(view['apis']) or '(none)'),
             'Strings it uses: ' + (', '.join(one_line(s) for s in view['strings']) or '(none)')]
    if with_code:
        parts += ['Decompiled body, every line with its number:'] + ['%d: %s' % (i, l) for i, l in enumerate(code_lines(view), 1)]
    task = TASK.strip().replace('{import_line_rule}', IMPORT_LINE if with_code else '').replace('{own_line_rule}', OWN_LINE if with_code else '')
    parts += ['END OF FUNCTION', '', task]
    return [{'role': 'system', 'content': SYSTEM.replace('{labels_md}', labels_md.strip())}, {'role': 'user', 'content': '\n'.join(parts)}]


def validator(view, with_code):
    count = len(code_lines(view))

    def cited(label, lines):
        if not isinstance(lines, list) or any(type(n) is not int for n in lines):
            raise ValueError('the lines of %s must be a list of numbers' % label)
        if not lines:
            raise ValueError('%s needs at least one line number' % label)
        if any(not 1 <= n <= count for n in lines):
            raise ValueError('%s cites a line outside 1-%d' % (label, count))
        return lines

    def validate(value):
        if not isinstance(value, dict) or not isinstance(value.get('imports'), list):
            raise ValueError('"imports" must be a list')
        found = {}
        for e in value['imports']:
            if not isinstance(e, dict) or e.get('label') not in API_LABELS + ('NONE',):
                raise ValueError('wrong entry in "imports": %r' % (e,))
            if e['label'] != 'NONE':
                found.setdefault(e['label'], set()).update(cited(e['label'], e.get('lines')) if with_code else ())
        for key, lines in (('own_work', 'own_lines'), ('own_work_2', 'own_lines_2')):
            if value.get(key) not in OWN_WORK:
                raise ValueError('"%s" must be one of %s' % (key, ', '.join(OWN_WORK)))
            label = OWN_WORK[value[key]]
            if label != 'NONE':
                found.setdefault(label, set()).update(cited(label, value.get(lines)) if with_code else ())
        return {**value, 'findings': [{'label': l, 'lines': sorted(found[l])} for l in LABELS if l in found]}
    return validate


def run(view, with_code, labels_md, config, seed, **kw):
    """One function, one seed. The record keeps every request and reply."""
    record = ask(config, messages(view, with_code, labels_md), schema(view, with_code), seed, validator(view, with_code), **kw)
    if record['status'] == 'OK':
        findings = record['value']['findings']
        record['labels'] = [f['label'] for f in findings]
        if with_code:
            text = code_lines(view)
            record['cited'] = [{'label': f['label'], 'line': n, 'text': text[n - 1]} for f in findings for n in f['lines']]
    return record


def to_result(record, pseudocode):
    """The scorer's 1A format."""
    if record['status'] != 'OK':
        return {'status': record['reason'], 'labels': [], 'seconds': record['seconds']}
    out = {'status': 'OK', 'labels': record['labels'], 'seconds': record['seconds']}
    if 'cited' in record:
        flat = {''.join(l.split()) for l in pseudocode.splitlines()} - {''}
        out['citations'] = [''.join(c['text'].split()) in flat for c in record['cited']]
    return out
