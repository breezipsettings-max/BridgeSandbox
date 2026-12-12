"""Python sandbox service for the chat site.

It holds NO AI keys and NO Discord token. Its only secret is SANDBOX_KEY, the shared password the main site sends.
POST /run    {code, stdin?, inputs?[{name,b64}]} -> {ok, stdout, stderr, exit, timedOut, blocked, truncated, ms, files[{name,size,b64}]}
             (inputs are placed in the folder in/ ; the program saves downloads in out/)
POST /open   {url, max?}  -> {ok, fetched, url, title, text, links[{text,url}], truncated, error}   (reads one public web page, PDF or text)
POST /search {q, n?}      -> {ok, results[{title,url,snippet}], source, error}                        (searches the web)
GET  /info                -> {ok, python, libs{name: version}, limits, helpers}    (needs the key; the site tells the AI what is installed)
GET  /ping                -> ok   (the main site uses this to wake the service up; do NOT point cron-job at it)
Start command (Render):  gunicorn index:app --workers 1 --threads 6 --timeout 120     (ONE worker: the job gate below lives in memory)
"""
import ast
import base64
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from importlib import metadata as _md

from flask import Flask, jsonify, request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
try:
    import fetcher            # only used for its address check; the page itself is read in a separate process
except Exception:             # a missing fetcher.py must not take the whole service down
    fetcher = None

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 6 * 1024 * 1024    # code plus up to a few input files (base64)

KEY = os.environ.get('SANDBOX_KEY', '')
WALL = max(5, min(int(os.environ.get('SANDBOX_SECONDS', '30')), 45))   # seconds one job may run
MAX_CODE = 40000
MAX_TEXT = 20000                       # characters of output kept
MAX_FILES, MAX_TOTAL = 10, 9 * 1024 * 1024
MAX_INPUTS, MAX_INPUT_BYTES = 6, 4 * 1024 * 1024      # files the user attached, placed in in/
MAX_STDIN = 20000
LIB_NAMES = ['numpy', 'pandas', 'scipy', 'scikit-learn', 'sympy', 'networkx', 'matplotlib', 'seaborn', 'pillow', 'python-docx', 'openpyxl',
             'xlsxwriter', 'python-pptx', 'reportlab', 'pypdf', 'requests', 'beautifulsoup4', 'lxml', 'markdown', 'pyyaml', 'tabulate',
             'qrcode', 'python-dateutil', 'pytz']
RUNNER = os.path.join(HERE, 'runner.py')
FETCHER = os.path.join(HERE, 'fetcher.py')
gate = threading.Semaphore(1)          # one program at a time: the free machine is small
for _f in (RUNNER, FETCHER):           # a file that was not committed to the repo is the most common deploy mistake
    if not os.path.exists(_f):
        print('[sandbox] MISSING FILE in the repo: ' + os.path.basename(_f) + ' (it must sit next to index.py)', file=sys.stderr, flush=True)
fgate = threading.Semaphore(2)         # up to two page reads at a time

# ---- what code is not allowed to do (best effort, checked before anything runs) ----
DENY_MODULES = {'subprocess', 'ctypes', 'multiprocessing', 'pty', 'socket', 'socketserver', 'selectors', 'signal', 'resource',
                'importlib', 'runpy', 'code', 'codeop', 'pickle', 'marshal', 'shelve', 'pdb', 'gc', 'inspect', 'builtins',
                'posix', 'nt', 'fcntl', 'mmap', 'ssl', 'ftplib', 'smtplib', 'telnetlib', 'imaplib', 'poplib', 'xmlrpc', 'webbrowser',
                'index', 'fetcher', 'runner', 'flask', 'werkzeug', 'gunicorn'}   # the last row: the service's own files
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
    """(text, cut): the start and the END of a file (the end holds the traceback), at most MAX_TEXT characters."""
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            head = f.read(MAX_TEXT * 4).decode('utf-8', 'replace')
            if len(head) <= MAX_TEXT and size <= MAX_TEXT * 4:
                return head, False
            keep_h = int(MAX_TEXT * 0.6)
            f.seek(max(0, size - MAX_TEXT * 2))
            tail = f.read().decode('utf-8', 'replace')[-int(MAX_TEXT * 0.4):]
        return head[:keep_h] + '\n...[output shortened: the middle was left out]...\n' + tail, True
    except OSError:
        return '', False


def clean_inputs(inputs):
    out, total = [], 0
    for it in (inputs if isinstance(inputs, list) else [])[:MAX_INPUTS]:
        if not isinstance(it, dict):
            continue
        name = re.sub(r'[^\w.\- ]', '_', os.path.basename(str(it.get('name') or 'file')))[:80].strip('. ') or 'file'
        try:
            data = base64.b64decode(str(it.get('b64') or ''), validate=False)
        except Exception:
            continue
        total += len(data)
        if total > MAX_INPUT_BYTES:
            break
        out.append((name, data))
    return out


def run_job(code, stdin_text='', inputs=None):
    work = tempfile.mkdtemp(prefix='job-')
    t0 = time.time()
    try:
        out_dir = os.path.join(work, 'out')
        os.makedirs(out_dir)
        in_dir = os.path.join(work, 'in')
        os.makedirs(in_dir)
        for nm, data in clean_inputs(inputs):
            with open(os.path.join(in_dir, nm), 'wb') as f:
                f.write(data)
        with open(os.path.join(work, '.stdin'), 'w', encoding='utf-8') as f:
            f.write(stdin_text[:MAX_STDIN])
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
        with open(so, 'wb') as fo, open(se, 'wb') as fe, open(os.path.join(work, '.stdin'), 'rb') as fi:
            p = subprocess.Popen([sys.executable, '-I', RUNNER, 'main.py'], cwd=work, env=env, stdin=fi,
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
        out_text, cut1 = read_text(so)
        err_text, cut2 = read_text(se)
        return {'ok': True, 'stdout': out_text, 'stderr': err_text, 'exit': p.returncode, 'timedOut': timed_out, 'truncated': cut1 or cut2,
                'ms': int((time.time() - t0) * 1000), 'files': files}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_fetcher(args, label):
    """Runs fetcher.py in a separate, limited process (a page read or a search) and returns its JSON answer."""
    work = tempfile.mkdtemp(prefix='page-')
    t0 = time.time()
    ms = lambda: int((time.time() - t0) * 1000)
    try:
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': work, 'TMPDIR': work, 'LANG': 'C.UTF-8', 'PYTHONIOENCODING': 'utf-8'}
        p = subprocess.Popen([sys.executable, '-I', FETCHER] + args, cwd=work, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=fetch_limits, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.communicate()
            return {'ok': True, 'fetched': False, 'error': 'The %s took too long.' % label, 'ms': ms()}
        try:
            data = json.loads(out.decode('utf-8', 'replace')[:300000])
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return {'ok': True, 'fetched': False, 'error': 'Could not read that %s.' % label, 'ms': ms()}
        data['ok'] = True
        data['ms'] = ms()
        return data
    finally:
        shutil.rmtree(work, ignore_errors=True)


def read_page(url, max_chars=None):
    args = [url] + ([str(max_chars)] if max_chars else [])
    return run_fetcher(args, 'page')


_search_cache = {}      # (words, n) -> (time, answer): the same search twice in ten minutes does not go out again


def web_search(q, n):
    key = (q.lower(), n)
    hit = _search_cache.get(key)
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    data = run_fetcher(['--search', q, str(n)], 'search')
    if data.get('results'):
        if len(_search_cache) > 100:
            _search_cache.clear()
        _search_cache[key] = (time.time(), data)
    return data


def lib_versions():
    out = {}
    for n in LIB_NAMES:
        try:
            out[n] = _md.version(n)
        except Exception:
            pass
    return out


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
    body = request.get_json(silent=True) or {}
    code, stdin_text = body.get('code'), body.get('stdin') or ''
    if not isinstance(code, str) or not code.strip():
        return jsonify(ok=False, error='No code.'), 400
    if len(code) > MAX_CODE:
        return jsonify(ok=False, error='That program is too long to run here.'), 413
    if not os.path.exists(RUNNER):
        return jsonify(ok=False, error='runner.py is missing from the sandbox repo (it must sit next to index.py).'), 503
    why = check(code)
    if why:
        return jsonify(ok=True, blocked=why, stdout='', stderr='', exit=None, timedOut=False, truncated=False, ms=0, files=[])
    if not gate.acquire(timeout=20):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    try:
        return jsonify(run_job(code, stdin_text if isinstance(stdin_text, str) else '', body.get('inputs')))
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
    body = request.get_json(silent=True) or {}
    url = body.get('url')
    if not isinstance(url, str) or not url.strip():
        return jsonify(ok=False, error='No address.'), 400
    try:
        max_chars = int(body.get('max') or 0) or None
    except (TypeError, ValueError):
        max_chars = None
    good, why = fetcher.check_url(url)
    if not good:   # a normal answer for the AI, not a service error
        return jsonify(ok=True, fetched=False, url=url[:300], error=why)
    if not fgate.acquire(timeout=10):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    try:
        return jsonify(read_page(url.strip(), max_chars))
    except Exception:
        app.logger.exception('page read failed')
        return jsonify(ok=False, error='The sandbox could not open that page.'), 500
    finally:
        fgate.release()


@app.post('/search')
def search_route():
    if not KEY:
        return jsonify(ok=False, error='SANDBOX_KEY is not set on this service.'), 503
    if not authed():
        return jsonify(ok=False, error='Wrong key.'), 401
    if not os.path.exists(FETCHER):
        return jsonify(ok=False, error='fetcher.py is missing from the sandbox repo.'), 503
    body = request.get_json(silent=True) or {}
    q = body.get('q')
    if not isinstance(q, str) or not q.strip():
        return jsonify(ok=False, error='No search text.'), 400
    try:
        n = max(1, min(int(body.get('n') or 8), 15))
    except (TypeError, ValueError):
        n = 8
    if not fgate.acquire(timeout=10):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    try:
        return jsonify(web_search(q.strip()[:300], n))
    except Exception:
        app.logger.exception('search failed')
        return jsonify(ok=False, error='The sandbox could not search.'), 500
    finally:
        fgate.release()


@app.get('/info')
def info():
    if not KEY:
        return jsonify(ok=False, error='SANDBOX_KEY is not set on this service.'), 503
    if not authed():
        return jsonify(ok=False, error='Wrong key.'), 401
    return jsonify(ok=True, python='%d.%d.%d' % sys.version_info[:3], libs=lib_versions(),
                   limits={'seconds': WALL, 'memoryMB': 750, 'files': MAX_FILES, 'inputs': MAX_INPUTS},
                   helpers=['web.search', 'web.read', 'web.text', 'web.research', 'web.json', 'web.save', 'web.show'])


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5055')))
