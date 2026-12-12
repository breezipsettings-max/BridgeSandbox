"""Python sandbox service for the chat site.

It holds NO AI keys and NO Discord token. Its only secret is SANDBOX_KEY, the shared password the main site sends.
POST /run   {code}  ->  {ok, stdout, stderr, exit, timedOut, blocked, ms, files[{name,size,b64}]}
POST /open  {url}   ->  {ok, fetched, url, title, text, links[{text,url}], truncated, error}   (reads one public web page)
GET  /ping          ->  ok   (the main site uses this to wake the service up; do NOT point cron-job at it)
"""
import ast
import base64
import hmac
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

from flask import Flask, jsonify, request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def find_file(name):
    """Path of a file next to index.py, found even if GitHub or Windows capitalised it (Runner.py, Fetcher.py)."""
    exact = os.path.join(HERE, name)
    if os.path.exists(exact):
        return exact
    try:
        for f in os.listdir(HERE):
            if f.lower() == name.lower():
                return os.path.join(HERE, f)
    except OSError:
        pass
    return exact


RUNNER = find_file('runner.py')
FETCHER = find_file('fetcher.py')
fetcher = None
try:                              # only used for its address check; the page itself is read in a separate process
    import importlib.util
    _spec = importlib.util.spec_from_file_location('fetcher_mod', FETCHER)
    fetcher = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(fetcher)
except Exception:                 # a missing fetcher.py must not take the whole service down
    fetcher = None

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 120 * 1024

KEY = os.environ.get('SANDBOX_KEY', '')
WALL = max(5, min(int(os.environ.get('SANDBOX_SECONDS', '25')), 40))   # seconds one job may run
MAX_CODE = 40000
MAX_TEXT = 20000                       # characters of output kept
MAX_FILES, MAX_TOTAL = 10, 9 * 1024 * 1024
gate = threading.Semaphore(1)          # one program at a time: the free machine is small
for _f in (RUNNER, FETCHER):           # a file that was not committed to the repo is the most common deploy mistake
    if not os.path.exists(_f):
        print('[sandbox] MISSING FILE in the repo: ' + os.path.basename(_f) + ' (it must sit next to index.py)', file=sys.stderr, flush=True)
fgate = threading.Semaphore(2)         # up to two page reads at a time

# ---- what code is not allowed to do (best effort, checked before anything runs) ----
DENY_MODULES = {'subprocess', 'ctypes', 'multiprocessing', 'pty', 'socket', 'socketserver', 'selectors', 'signal', 'resource',
                'importlib', 'runpy', 'code', 'codeop', 'pickle', 'marshal', 'shelve', 'pdb', 'gc', 'inspect', 'builtins',
                'posix', 'nt', 'fcntl', 'mmap', 'ssl', 'ftplib', 'smtplib', 'telnetlib', 'imaplib', 'poplib', 'xmlrpc', 'webbrowser'}
DENY_NAMES = {'eval', 'exec', 'compile', '__import__', 'getattr', 'setattr', 'delattr', 'globals', 'locals', 'vars', 'breakpoint',
              'exit_all', '__builtins__', '__loader__', '__spec__'}
DENY_ATTRS = {'system', 'popen', 'fork', 'forkpty', 'kill', 'killpg', 'execv', 'execve', 'execl', 'execle', 'execlp', 'execlpe',
              'execvp', 'execvpe', 'startfile', 'setrlimit', 'chroot', 'chmod', 'chown', 'putenv', 'unsetenv', 'modules',
              'environ', 'environb', 'getenv', 'posix_spawn', 'posix_spawnp', 'dlopen', 'check_output', 'check_call'}
OK_DUNDER = {'__name__', '__main__', '__init__', '__str__', '__repr__', '__len__', '__iter__', '__next__', '__enter__', '__exit__',
             '__eq__', '__ne__', '__lt__', '__gt__', '__le__', '__ge__', '__hash__', '__doc__', '__call__', '__getitem__',
             '__setitem__', '__contains__', '__add__', '__sub__', '__mul__', '__bool__', '__post_init__', '__slots__'}
BAD_PATH = re.compile(r'^(~|/(proc|etc|sys|root|home|var|dev|run|mnt|opt|usr|bin|sbin|boot|srv|lib|lib64)($|/))|(^|/)\.\.(/|$)')


def check(code):
    """Return a short reason if the code uses something that is not allowed, else None."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None  # let Python report the real syntax error when it runs
    for n in ast.walk(tree):
        line = getattr(n, 'lineno', 0)
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split('.')[0] in DENY_MODULES:
                    return f'importing {a.name} is not allowed (line {line})'
        elif isinstance(n, ast.ImportFrom):
            root = (n.module or '').split('.')[0]
            if root in DENY_MODULES:
                return f'importing from {n.module} is not allowed (line {line})'
            for a in n.names:
                if root == 'os' and (a.name in DENY_ATTRS or a.name.startswith(('spawn', 'exec'))):
                    return f'os.{a.name} is not allowed (line {line})'
        elif isinstance(n, ast.Name):
            if n.id in DENY_NAMES:
                return f'{n.id} is not allowed (line {line})'
            if n.id.startswith('__') and n.id not in OK_DUNDER:
                return f'{n.id} is not allowed (line {line})'
        elif isinstance(n, ast.Attribute):
            at = n.attr
            if at in DENY_ATTRS or at.startswith(('spawn', 'create_subprocess')):
                return f'.{at} is not allowed (line {line})'
            if at.startswith('__') and at not in OK_DUNDER:
                return f'.{at} is not allowed (line {line})'
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            if BAD_PATH.search(n.value.strip()):
                return f'that file path is not allowed (line {line}); save files in the out folder only'
    return None


def limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (WALL, WALL + 2))
    resource.setrlimit(resource.RLIMIT_AS, (750 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def fetch_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (12, 14))
    resource.setrlimit(resource.RLIMIT_AS, (500 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))      # the page reader writes no files
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def read_text(path):
    try:
        with open(path, 'rb') as f:
            return f.read(MAX_TEXT * 4).decode('utf-8', 'replace')[:MAX_TEXT]
    except OSError:
        return ''


def run_job(code):
    work = tempfile.mkdtemp(prefix='job-')
    t0 = time.time()
    try:
        out_dir = os.path.join(work, 'out')
        os.makedirs(out_dir)
        with open(os.path.join(work, 'main.py'), 'w', encoding='utf-8') as f:
            f.write(code)
        env = {
            'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': work, 'TMPDIR': work, 'LANG': 'C.UTF-8',
            'PYTHONIOENCODING': 'utf-8', 'PYTHONDONTWRITEBYTECODE': '1', 'MPLBACKEND': 'Agg',
            'MPLCONFIGDIR': os.path.join(work, '.mpl'), 'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1',
            'MKL_NUM_THREADS': '1', 'NUMEXPR_NUM_THREADS': '1',
        }
        so, se = os.path.join(work, '.stdout'), os.path.join(work, '.stderr')
        timed_out = False
        with open(so, 'wb') as fo, open(se, 'wb') as fe:
            p = subprocess.Popen([sys.executable, '-I', RUNNER, 'main.py'], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                 stdout=fo, stderr=fe, preexec_fn=limits, start_new_session=True)
            try:
                p.wait(timeout=WALL)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(p.pid, 9)
                except OSError:
                    pass
                p.wait()
        files, total = [], 0
        for entry in sorted(os.scandir(out_dir), key=lambda e: e.name):
            if len(files) >= MAX_FILES:
                break
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or total + st.st_size > MAX_TOTAL:
                continue
            with open(entry.path, 'rb') as f:
                data = f.read()
            total += len(data)
            files.append({'name': re.sub(r'[^\w.\- ]', '_', entry.name)[:80] or 'file', 'size': len(data),
                          'b64': base64.b64encode(data).decode()})
        return {'ok': True, 'stdout': read_text(so), 'stderr': read_text(se), 'exit': p.returncode, 'timedOut': timed_out,
                'ms': int((time.time() - t0) * 1000), 'files': files}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def read_page(url):
    """Reads one page in a separate, limited process (fetcher.py) and returns its JSON answer."""
    import json
    work = tempfile.mkdtemp(prefix='page-')
    t0 = time.time()
    try:
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': work, 'TMPDIR': work, 'LANG': 'C.UTF-8', 'PYTHONIOENCODING': 'utf-8'}
        p = subprocess.Popen([sys.executable, '-I', FETCHER, url], cwd=work, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=fetch_limits, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.communicate()
            return {'ok': True, 'fetched': False, 'url': url, 'error': 'The page took too long to open.', 'ms': int((time.time() - t0) * 1000)}
        try:
            data = json.loads(out.decode('utf-8', 'replace')[:300000])
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return {'ok': True, 'fetched': False, 'url': url, 'error': 'Could not read that page.', 'ms': int((time.time() - t0) * 1000)}
        data['ok'] = True
        data['ms'] = int((time.time() - t0) * 1000)
        return data
    finally:
        shutil.rmtree(work, ignore_errors=True)


def authed():
    return bool(KEY) and hmac.compare_digest(request.headers.get('X-Sandbox-Key', ''), KEY)


@app.get('/')
def home():
    return 'Python sandbox. Nothing to see here.'


@app.get('/ping')
def ping():
    return 'ok'


@app.post('/run')
def run():
    if not KEY:
        return jsonify(ok=False, error='SANDBOX_KEY is not set on this service.'), 503
    if not authed():
        return jsonify(ok=False, error='Wrong key.'), 401
    code = (request.get_json(silent=True) or {}).get('code')
    if not isinstance(code, str) or not code.strip():
        return jsonify(ok=False, error='No code.'), 400
    if len(code) > MAX_CODE:
        return jsonify(ok=False, error='That program is too long to run here.'), 413
    if not os.path.exists(RUNNER):
        return jsonify(ok=False, error='runner.py is missing from the sandbox repo (it must sit next to index.py).'), 503
    why = check(code)
    if why:
        return jsonify(ok=True, blocked=why, stdout='', stderr='', exit=None, timedOut=False, ms=0, files=[])
    if not gate.acquire(timeout=20):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    try:
        return jsonify(run_job(code))
    except Exception:  # never leak details
        app.logger.exception('job failed')
        return jsonify(ok=False, error='The sandbox could not run that.'), 500
    finally:
        gate.release()


@app.post('/open')
def open_page():
    if not KEY:
        return jsonify(ok=False, error='SANDBOX_KEY is not set on this service.'), 503
    if not authed():
        return jsonify(ok=False, error='Wrong key.'), 401
    if fetcher is None or not os.path.exists(FETCHER):
        return jsonify(ok=False, error='fetcher.py is missing from the sandbox repo.'), 503
    url = (request.get_json(silent=True) or {}).get('url')
    if not isinstance(url, str) or not url.strip():
        return jsonify(ok=False, error='No address.'), 400
    good, why = fetcher.check_url(url)
    if not good:   # a normal answer for the AI, not a service error
        return jsonify(ok=True, fetched=False, url=url[:300], error=why)
    if not fgate.acquire(timeout=10):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    try:
        return jsonify(read_page(url.strip()))
    except Exception:
        app.logger.exception('page read failed')
        return jsonify(ok=False, error='The sandbox could not open that page.'), 500
    finally:
        fgate.release()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5055')))
