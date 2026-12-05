"""Small client for the local Ollama server (loopback only), with typed outcomes.

SLM failure (counts as wrong, never re-run):      INVALID_OUTPUT, TIMEOUT, CONTEXT_OVERFLOW
Infrastructure failure (run is aborted, no result file is written, the same run is started again): InfrastructureError
"""
import json
import socket
import time
import urllib.error
import urllib.request

HOST = 'http://127.0.0.1:11434'


class InfrastructureError(Exception):
    """Connection refused/reset, HTTP 5xx, wrong model digest, or a reply that is not the API's JSON."""


class ContextOverflow(Exception):
    pass


class CallTimeout(Exception):
    pass


def _open(path, body=None, timeout=30):
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
    request = urllib.request.Request(HOST + path, data=data, headers={'Content-Type': 'application/json'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as r:
        return r.read()


def server_identity(model, digest):
    """Version of the server; raises when the pinned model is not exactly the one that is served."""
    try:
        version = json.loads(_open('/api/version'))['version']
        models = {m['name']: m['digest'] for m in json.loads(_open('/api/tags'))['models']}
    except (OSError, ValueError, KeyError) as e:
        raise InfrastructureError('server check: %r' % e) from e
    if models.get(model) != digest:
        raise InfrastructureError('model digest is %r, pinned %r' % (models.get(model), digest))
    return version


def chat(config, messages, schema, seed, opener=_open):
    """One call. Returns (request, reply, seconds). `opener` is replaced in tests."""
    request = {'model': config['model'], 'messages': messages, 'stream': False, 'think': config['think'], 'format': schema,
               'truncate': False, 'shift': False, 'keep_alive': config['keep_alive'],
               'options': {'temperature': config['temperature'], 'seed': seed, 'num_ctx': config['num_ctx'], 'num_predict': config['num_predict'],
                           'top_k': config['top_k'], 'top_p': config['top_p'], 'repeat_penalty': config['repeat_penalty']}}
    started = time.time()
    try:
        raw = opener('/api/chat', request, config['timeout_seconds'])
        reply = json.loads(raw)
    except urllib.error.HTTPError as e:
        text = e.read().decode('utf-8', 'replace')
        if e.code == 400 and ('context' in text or 'exceed' in text):
            raise ContextOverflow(text) from e
        raise InfrastructureError('HTTP %d %s' % (e.code, text[:400])) from e
    except (TimeoutError, socket.timeout) as e:
        raise CallTimeout('no complete reply in %s s' % config['timeout_seconds']) from e
    except (OSError, ValueError) as e:
        if isinstance(getattr(e, 'reason', None), (TimeoutError, socket.timeout)):
            raise CallTimeout('no complete reply in %s s' % config['timeout_seconds']) from e
        raise InfrastructureError(repr(e)) from e
    if 'message' not in reply or not reply.get('done'):
        raise InfrastructureError('incomplete reply: %s' % str(reply)[:400])
    used = reply.get('prompt_eval_count', 0) + reply.get('eval_count', 0)
    sent = sum(len(m['content']) for m in messages)
    if used >= config['num_ctx'] or reply.get('prompt_eval_count', 0) < sent / config['max_chars_per_token']:
        raise ContextOverflow('prompt_eval_count %s, eval_count %s, num_ctx %s, %d characters sent'
                              % (reply.get('prompt_eval_count'), reply.get('eval_count'), config['num_ctx'], sent))
    return request, reply, round(time.time() - started, 3)


def ask(config, messages, schema, seed, validate, opener=_open):
    """Call, validate the format, repair at most config['repairs'] times. Returns a record; never raises for SLM failures."""
    calls, messages, started = [], list(messages), time.time()
    for attempt in range(config['repairs'] + 1):
        if attempt:
            config = {**config, **config.get('repair_options', {})}
        try:
            request, reply, seconds = chat(config, messages, schema, seed, opener)
        except ContextOverflow as e:
            return {'status': 'FAILED', 'reason': 'CONTEXT_OVERFLOW', 'detail': str(e), 'calls': calls, 'seconds': round(time.time() - started, 3)}
        except CallTimeout as e:
            return {'status': 'FAILED', 'reason': 'TIMEOUT', 'detail': str(e), 'calls': calls, 'seconds': round(time.time() - started, 3)}
        calls.append({'request': request, 'reply': reply, 'seconds': seconds})
        text = reply['message'].get('content', '')
        try:
            if reply.get('done_reason') == 'length':
                raise ValueError('the answer was cut off at the length limit')
            value = validate(json.loads(text))
            return {'status': 'OK', 'value': value, 'calls': calls, 'seconds': round(time.time() - started, 3)}
        except (ValueError, KeyError, TypeError) as e:
            error = '%s: %s' % (type(e).__name__, e)
            calls[-1]['format_error'] = error
            messages = messages + [{'role': 'assistant', 'content': text or '(empty)'},
                                   {'role': 'user', 'content': config['repair_text'] % str(e)[:300]}]
    return {'status': 'FAILED', 'reason': 'INVALID_OUTPUT', 'detail': error, 'calls': calls, 'seconds': round(time.time() - started, 3)}
