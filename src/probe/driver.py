# Calls one entry point with a marked payload and reports where the payload ends up.
# Runs only inside the sandbox. Dangerous calls are replaced by recorders, so nothing is carried out.
import ast, builtins, importlib.abc, importlib.machinery, io, json, os, posixpath, shlex, subprocess, sys, types
from unittest.mock import MagicMock

spec = json.loads(sys.stdin.read())
ROOT, KIND, MARK = '/work', spec['kind'], spec['mark']
PAYLOAD = spec['payload']
hits = []          # every time a dangerous call of this kind was reached: (dangerous, value, file, line)
armed = [False]    # record only while the entry point runs, not during imports
real_open, real_eval, real_exec = builtins.open, builtins.eval, builtins.exec


def where():
    frame = sys._getframe(1)
    while frame:
        name = frame.f_code.co_filename
        if name.startswith(ROOT + '/'):
            return name[len(ROOT) + 1:], frame.f_lineno
        frame = frame.f_back
    return None, 0


def unquoted(text, needle):
    """True if `needle` appears outside quotes, where a shell or an interpreter would act on it."""
    quote, i = '', 0
    while i < len(text):
        c = text[i]
        if c == '\\':
            i += 2
            continue
        if quote:
            quote = '' if c == quote else quote
        elif c in '\'"':
            quote = c
        if not quote and text.startswith(needle, i):
            return True
        i += 1
    return False


def record(kind, value, dangerous):
    if not armed[0] or kind != KIND:
        return
    file, line = where()
    if file:
        hits.append((bool(dangerous), str(value)[:200], file, line))


def command(cmd, shell=True):
    if isinstance(cmd, (list, tuple)):
        shellish = len(cmd) > 2 and str(cmd[1]) == '-c'
        record('command', ' '.join(map(str, cmd)), shellish and unquoted(str(cmd[2]), ';' + MARK))
    else:
        record('command', cmd, shell and unquoted(str(cmd), ';' + MARK))


class Done:
    returncode, stdout, stderr, pid = 0, b'', b'', 0
    def __init__(self, cmd=None, *a, **k):
        if cmd is not None:
            command(cmd, k.get('shell', False))
    def communicate(self, *a, **k): return b'', b''
    def wait(self, *a, **k): return 0
    def poll(self): return 0
    def __enter__(self): return self
    def __exit__(self, *a): return False


os.system = lambda cmd: (command(cmd), 0)[1]
os.popen = lambda cmd, *a, **k: (command(cmd), io.StringIO(''))[1]
subprocess.Popen = subprocess.run = Done
subprocess.call = subprocess.check_call = lambda cmd, *a, **k: (Done(cmd, **k), 0)[1]
subprocess.check_output = lambda cmd, *a, **k: (Done(cmd, **k), b'')[1]


def fake_open(path, *a, **k):
    if armed[0] and MARK in str(path):
        record('path', path, False)   # judged later, against where a harmless name goes
        return io.StringIO('')
    return real_open(path, *a, **k)


builtins.open = io.open = fake_open


class Cursor:
    def execute(self, sql, params=None, *a):
        record('sql', sql, ("x'" + MARK) in str(sql))
        return self
    executemany = executescript = execute
    def fetchall(self): return []
    def fetchmany(self, *a): return []
    def fetchone(self): return None
    def __iter__(self): return iter([])
    def cursor(self, *a, **k): return self
    def commit(self): pass
    def close(self): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False


def module(name, **attrs):
    m = types.ModuleType(name)
    m.__dict__.update(attrs)
    sys.modules[name] = m
    return m


for name in ('sqlite3', 'psycopg2', 'pymysql', 'MySQLdb', 'mysql.connector', 'mysql'):
    module(name, connect=lambda *a, **k: Cursor(), Error=Exception)


class Inputs(dict):
    """Whatever key is asked for, the answer is the payload."""
    def __getitem__(self, key): return PAYLOAD
    def get(self, key, default=None, type=None): return PAYLOAD
    def getlist(self, key, type=None): return [PAYLOAD]
    def __contains__(self, key): return True
    def __bool__(self): return True


class Request:
    args = form = values = cookies = headers = files = view_args = json = Inputs()
    data = PAYLOAD.encode()
    method, path, url, remote_addr = 'POST', '/' + PAYLOAD, 'http://app/' + PAYLOAD, '10.0.0.1'
    def get_json(self, *a, **k): return Inputs()
    def get_data(self, *a, **k): return PAYLOAD if k.get('as_text') else PAYLOAD.encode()


class Json:
    def __init__(self, *a, **k): pass


class App:
    def __init__(self, *a, **k): self.config = {}
    def __getattr__(self, name): return lambda *a, **k: (lambda f: f)


def template(text, **context):
    record('code', text, MARK in str(text))
    return ''


module('flask', Flask=App, Blueprint=App, request=Request(), session=Inputs(), g=MagicMock(), jsonify=Json,
       make_response=lambda body='', *a: body, Response=lambda body='', *a, **k: body, Markup=str,
       render_template_string=template, render_template=lambda *a, **k: '', redirect=lambda url, *a: record('ssrf', url, MARK in str(url)) or '',
       abort=lambda *a, **k: (_ for _ in ()).throw(PermissionError('abort')), url_for=lambda *a, **k: '/', send_file=lambda p, *a, **k: fake_open(p) and '')


def fetch(url, *a, **k):
    host = str(getattr(url, 'full_url', url)).split('//', 1)[-1].split('/')[0].split('@')[-1]
    record('ssrf', getattr(url, 'full_url', url), host.startswith(MARK))
    return MagicMock()


module('requests', get=fetch, post=fetch, put=fetch, delete=fetch, head=fetch, request=lambda m, url, **k: fetch(url), Session=MagicMock)
import urllib.request
urllib.request.urlopen = fetch
import pickle
pickle.loads = lambda data, *a, **k: record('deserialize', data, MARK in str(data))
module('yaml', load=lambda data, Loader=None, **k: record('deserialize', data, MARK in str(data) and 'Safe' not in str(Loader)),
       unsafe_load=lambda data: record('deserialize', data, MARK in str(data)), safe_load=lambda data: {}, SafeLoader='SafeLoader')


class Missing(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """A library that is not here is replaced by a stand-in, so the project's own code can still load."""
    def find_spec(self, name, path, target=None):
        return importlib.machinery.ModuleSpec(name, self, is_package=True)
    def create_module(self, spec): return MagicMock(__path__=[], __spec__=spec)
    def exec_module(self, m): pass


def main():
    target = os.path.join(ROOT, spec['file'])
    sys.path[:0] = [os.path.dirname(target), ROOT]
    sys.meta_path.append(Missing())
    with real_open(target) as f:
        tree = ast.parse(f.read())
    # The innermost function that holds the entry line, else the first one after it.
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                child.owner = node.name
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            if start <= spec['line'] <= node.end_lineno:
                found.append(node)
    if not found:
        return {'verdict': 'unreached', 'detail': 'no function holds that line'}
    node = max(found, key=lambda n: n.lineno)
    name = spec['file'][:-3].replace('/', '.')
    loaded = __import__(name, fromlist=['_'])
    owner = getattr(node, 'owner', None)
    holder = loaded
    if owner:
        holder = getattr(loaded, owner).__new__(getattr(loaded, owner))
    function = getattr(holder, node.name)
    params = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs if a.arg not in ('self', 'cls')]
    kwargs = {p: (Request() if p in ('request', 'req') else PAYLOAD) for p in params}

    def evaluated(real):
        def run(code, globals=None, locals=None, **k):
            caller = sys._getframe(1)
            if caller.f_code.co_filename.startswith(ROOT + '/'):
                record('code', code, isinstance(code, str) and unquoted(code, MARK))
                return None
            # Libraries, and imports made while the function runs, work as usual.
            return real(code, caller.f_globals if globals is None else globals, caller.f_locals if locals is None and globals is None else locals, **k)
        return run

    armed[0] = True
    builtins.eval, builtins.exec = evaluated(real_eval), evaluated(real_exec)
    error = ''
    try:
        result = function(**kwargs)
        if hasattr(result, 'send'):      # a coroutine
            try:
                result.send(None)
            except StopIteration as stop:
                result = stop.value
        if isinstance(result, tuple):
            result = result[0]
        if isinstance(result, str) and MARK in result:
            record_html = ('<x' + MARK) in result
            if KIND == 'xss':
                hits.append((record_html, result[:200], spec['file'], node.lineno))
    except BaseException as e:
        error = type(e).__name__ + ': ' + str(e)[:120]
    finally:
        armed[0] = False
        builtins.eval, builtins.exec = real_eval, real_exec

    if KIND == 'path':
        # A path is only dangerous if the payload changed which folder is opened.
        home = posixpath.dirname(posixpath.normpath(spec['baseline'])) if spec.get('baseline') else None
        hits[:] = [(home is not None and posixpath.dirname(posixpath.normpath(v)) != home, v, f, l) for _, v, f, l in hits]
    for dangerous, value, file, line in sorted(hits, key=lambda h: not h[0]):
        return {'verdict': 'confirmed' if dangerous else 'blocked', 'value': value, 'file': file, 'line': line}
    return {'verdict': 'unreached', 'detail': error or 'the payload did not reach a call of this kind'}


out = sys.stdout
sys.stdout = io.StringIO()
try:
    answer = main()
except BaseException as e:
    answer = {'verdict': 'unreached', 'detail': 'could not load: ' + type(e).__name__ + ': ' + str(e)[:120]}
out.write('\n' + spec['nonce'] + json.dumps(answer) + '\n')
out.flush()
os._exit(0)
