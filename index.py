"""Python sandbox service for the chat site.

It holds NO AI keys and NO Discord token. Its only secret is SANDBOX_KEY, the shared password the main site sends.
POST /run    {code, stdin?, inputs?[{name,b64}], ws?} -> {ok, stdout, stderr, exit, timedOut, blocked, truncated, ms, files[{name,size,b64}], workspace[{name,size}]}
             (inputs are placed in the folder in/ ; the program saves downloads in out/ ;
              ws = an unguessable id of the chat: files from earlier runs of the same chat (saved in out/ or attached) come back in in/ for about an hour)
POST /open   {url, max?}  -> {ok, fetched, url, title, text, links[{text,url}], truncated, error}   (reads one public web page, PDF or text)
POST /search {q, n?}      -> {ok, results[{title,url,snippet}], source, error}                        (searches the web)
GET  /info                -> {ok, python, libs{name: version}, more[import names], limits, helpers}    (needs the key; the site tells the AI what is installed)
GET  /ping                -> 204, empty body   (the main site uses this to wake the service up; do NOT point cron-job at it)
Start command (Render):  gunicorn index:app --workers 1 --threads 6 --timeout 900     (ONE worker: the job gate below lives in memory)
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

from flask import Flask, Response, jsonify, request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
try:
    import fetcher            # only used for its address check; the page itself is read in a separate process
except Exception:             # a missing fetcher.py must not take the whole service down
    fetcher = None

import langs

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024    # code plus up to a few input files (base64: 6 MB of files is about 8 MB)

KEY = os.environ.get('SANDBOX_KEY', '')
WALL = max(5, min(int(os.environ.get('SANDBOX_SECONDS', '600')), 900))   # seconds one job may run (default 10 minutes; set SANDBOX_SECONDS on Render to change it, max 900)
MAX_CODE = 40000
MAX_TEXT = 20000                       # characters of output kept
MAX_FILES, MAX_TOTAL = 10, 9 * 1024 * 1024
MAX_INPUTS, MAX_INPUT_BYTES = 6, 6 * 1024 * 1024      # files the user attached, placed in in/
MAX_STDIN = 20000
LIB_NAMES = ['numpy', 'pandas', 'scipy', 'scikit-learn', 'statsmodels', 'sympy', 'networkx', 'matplotlib', 'seaborn', 'plotly', 'pillow',
             'scikit-image', 'opencv-python-headless', 'imageio', 'wordcloud', 'python-docx', 'openpyxl', 'xlsxwriter', 'xlrd', 'python-pptx',
             'reportlab', 'fpdf2', 'pypdf', 'pdfplumber', 'pymupdf', 'requests', 'beautifulsoup4', 'lxml', 'html5lib', 'markdown', 'pyyaml',
             'tabulate', 'qrcode', 'python-dateutil', 'pytz', 'rapidfuzz', 'regex', 'unidecode', 'python-slugify', 'faker', 'humanize', 'shapely',
             'pyarrow', 'numexpr', 'joblib', 'tqdm', 'mpmath', 'sortedcontainers', 'more-itertools', 'jinja2', 'chardet', 'emoji']
EXTRA_LIBS = {'httpx': 'httpx', 'tenacity': 'tenacity', 'pydantic': 'pydantic', 'attrs': 'attr', 'boltons': 'boltons', 'toolz': 'toolz',
              'rich': 'rich', 'prettytable': 'prettytable', 'tomli-w': 'tomli_w', 'markdownify': 'markdownify', 'html2text': 'html2text',
              'cssselect': 'cssselect', 'ftfy': 'ftfy', 'langdetect': 'langdetect', 'textdistance': 'textdistance', 'jellyfish': 'jellyfish',
              'num2words': 'num2words', 'inflect': 'inflect', 'babel': 'babel', 'pycountry': 'pycountry', 'phonenumbers': 'phonenumbers',
              'python-stdnum': 'stdnum', 'dateparser': 'dateparser', 'arrow': 'arrow', 'croniter': 'croniter', 'holidays': 'holidays',
              'jsonschema': 'jsonschema', 'jmespath': 'jmespath', 'jsonpath-ng': 'jsonpath_ng', 'json5': 'json5', 'jsonlines': 'jsonlines',
              'orjson': 'orjson', 'msgpack': 'msgpack', 'xmltodict': 'xmltodict', 'defusedxml': 'defusedxml', 'lark': 'lark',
              'email-validator': 'email_validator', 'filetype': 'filetype', 'zstandard': 'zstandard', 'py7zr': 'py7zr', 'pycryptodome': 'Crypto',
              'docx2txt': 'docx2txt', 'docxtpl': 'docxtpl', 'odfpy': 'odf', 'striprtf': 'striprtf', 'ebooklib': 'ebooklib',
              'pefile': 'pefile', 'dnfile': 'dnfile', 'dncil': 'dncil', 'capstone': 'capstone', 'pyelftools': 'elftools', 'macholib': 'macholib'}
# ^ the rest of requirements.txt: pip name -> the name to import. /info reports the ones really installed (names only) so the AI can use them
RUNNER = os.path.join(HERE, 'runner.py')
FETCHER = os.path.join(HERE, 'fetcher.py')
gate = threading.Semaphore(1)          # one program at a time: the free machine is small

SERVICE_MB = 110                       # room kept free for the web service itself


def memory_cap():
    """RAM one job may use: SANDBOX_MEMORY_MB (default 512), lowered when the whole machine is too small for that."""
    want = max(64, int(os.environ.get('SANDBOX_MEMORY_MB', '512')))
    for path in ('/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory/memory.limit_in_bytes'):
        try:
            with open(path) as f:
                total = int(f.read()) // (1024 * 1024)
        except (OSError, ValueError):
            continue
        if total < 1 << 20:            # a huge number means "no limit"
            return max(64, min(want, total - SERVICE_MB))
    return want


MEMORY_MB = memory_cap()


def job_memory_mb(root):
    """Resident RAM of the job: its session plus every descendant."""
    procs = {}
    for pid in os.listdir('/proc'):
        if pid.isdigit():
            try:
                with open('/proc/%s/stat' % pid, 'rb') as f:
                    s = f.read().rsplit(b')', 1)[1].split()
                procs[int(pid)] = (int(s[1]), int(s[3]), int(s[21]))     # parent, session, pages
            except (OSError, IndexError, ValueError):
                pass
    mine = {p for p, v in procs.items() if p == root or v[1] == root}
    while True:
        more = {p for p, v in procs.items() if v[0] in mine} - mine
        if not more:
            break
        mine |= more
    return sum(procs[p][2] for p in mine) * os.sysconf('SC_PAGE_SIZE') // (1024 * 1024), mine

# SPEED: the free machine has a tiny slice of one CPU, so work that every run repeated was very slow (about 10 times slower than a normal computer).
# (1) matplotlib builds a font cache the first time it runs in a folder; every job had a NEW empty folder, so every chart paid for it again.
#     All jobs now share one cache folder, filled once at start-up. (2) Importing numpy / pandas / scipy / scikit-learn / matplotlib reads many files from a slow disk;
#     a throwaway process imports them once at start-up so they sit in memory when the first real program arrives.
MPL_CACHE = os.path.join(tempfile.gettempdir(), 'sbx-mpl-cache')
WARM_CODE = ('import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt; plt.figure(); plt.plot([1, 2]); plt.close("all"); '
             'import numpy, pandas, scipy.stats, sklearn.neural_network, sklearn.ensemble, sklearn.linear_model, sklearn.model_selection, seaborn')


def warm_up():
    try:
        os.makedirs(MPL_CACHE, exist_ok=True)
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': MPL_CACHE, 'MPLCONFIGDIR': MPL_CACHE, 'MPLBACKEND': 'Agg', 'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1'}
        subprocess.run([sys.executable, '-I', '-W', 'ignore', '-c', WARM_CODE], env=env, cwd=MPL_CACHE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240)
    except Exception:
        pass


if os.environ.get('SANDBOX_NO_WARMUP') != '1':
    threading.Thread(target=warm_up, daemon=True).start()
# ---- workspace: files a chat made (or attached) stay for about an hour, so the next program of the SAME chat finds them in in/ ----
WS_ROOT = os.path.join(tempfile.gettempdir(), 'sbws')
WS_TTL = 60 * 60                                       # seconds a workspace is kept after its last use
WS_MAX_FILES, WS_MAX_BYTES = 30, 24 * 1024 * 1024      # per chat
WS_MAX_SPACES, WS_MAX_TOTAL = 40, 200 * 1024 * 1024    # all chats together
WS_ID = re.compile(r'^[0-9a-f]{16,64}$')
for _f in (RUNNER, FETCHER):           # a file that was not committed to the repo is the most common deploy mistake
    if not os.path.exists(_f):
        print('[sandbox] MISSING FILE in the repo: ' + os.path.basename(_f) + ' (it must sit next to index.py)', file=sys.stderr, flush=True)
fgate = threading.Semaphore(2)         # up to two page reads at a time

# ---- what code is not allowed to do (best effort, checked before anything runs) ----
DENY_MODULES = {'subprocess', 'ctypes', 'multiprocessing', 'pty', 'socket', 'socketserver', 'selectors', 'signal', 'resource',
                'importlib', 'runpy', 'code', 'codeop', 'pickle', 'marshal', 'shelve', 'pdb', 'gc', 'inspect', 'builtins',
                'posix', 'nt', 'fcntl', 'mmap', 'ssl', 'ftplib', 'smtplib', 'telnetlib', 'imaplib', 'poplib', 'xmlrpc', 'webbrowser',
                'index', 'fetcher', 'runner', 'flask', 'werkzeug', 'gunicorn',
                '_socket', '_ssl', '_posixsubprocess', '_ctypes', '_multiprocessing', '_winapi', 'cffi'}   # the last rows: the service's own files and the low-level doors under socket, ctypes and subprocess
DENY_NAMES = {'eval', 'exec', 'compile', '__import__', 'getattr', 'setattr', 'delattr', 'globals', 'locals', 'vars', 'breakpoint',
              'exit_all', '__builtins__', '__loader__', '__spec__'}
DENY_ATTRS = {'system', 'popen', 'fork', 'forkpty', 'kill', 'killpg', 'execv', 'execve', 'execl', 'execle', 'execlp', 'execlpe',
              'execvp', 'execvpe', 'startfile', 'setrlimit', 'chroot', 'chmod', 'chown', 'putenv', 'unsetenv', 'modules',
              'environ', 'environb', 'getenv', 'posix_spawn', 'posix_spawnp', 'dlopen', 'check_output', 'check_call',
              'ctypeslib', 'load_library', 'LoadLibrary', 'CDLL', 'PyDLL', 'cdll', 'pydll', 'WinDLL', 'Popen', 'fork_exec', 'subprocess', '_posixsubprocess'}   # the last row: loading native libraries (numpy.ctypeslib and friends)
OK_DUNDER = {'__name__', '__main__', '__init__', '__str__', '__repr__', '__len__', '__iter__', '__next__', '__enter__', '__exit__',
             '__eq__', '__ne__', '__lt__', '__gt__', '__le__', '__ge__', '__hash__', '__doc__', '__call__', '__getitem__',
             '__setitem__', '__contains__', '__add__', '__sub__', '__mul__', '__bool__', '__post_init__', '__slots__',
             # harmless operator methods (a user's own Vector or Money class) and the version string that libraries expose
             '__truediv__', '__floordiv__', '__mod__', '__pow__', '__neg__', '__pos__', '__abs__', '__radd__', '__rsub__', '__rmul__',
             '__rtruediv__', '__rfloordiv__', '__rmod__', '__rpow__', '__and__', '__or__', '__xor__', '__invert__', '__lshift__', '__rshift__',
             '__matmul__', '__iadd__', '__isub__', '__imul__', '__itruediv__', '__int__', '__float__', '__index__', '__round__', '__reversed__',
             '__delitem__', '__missing__', '__format__', '__bytes__', '__copy__', '__deepcopy__', '__version__', '__all__', '__annotations__'}
BAD_PATH = re.compile(r'^(~|/(proc|etc|sys|root|home|var|dev|run|mnt|opt|usr|bin|sbin|boot|srv|lib|lib64)($|/))|(^|/)\.\.(/|$)')


def check(code):
    """Return a short reason if the code uses something that is not allowed, else None."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None  # let Python report the real syntax error when it runs
    fine = set()   # getattr(obj, "name") with a plain constant name that is not private or on the list is harmless: only those calls are let through
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('getattr', 'setattr', 'delattr') and len(n.args) >= 2
                and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str) and not n.keywords):
            a = n.args[1].value
            if a.isidentifier() and not a.startswith('_') and a not in DENY_ATTRS and not a.startswith(('spawn', 'create_subprocess')):
                fine.add(id(n.func))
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
                if root == 'asyncio' and a.name == 'subprocess':
                    return f'importing asyncio.subprocess is not allowed (line {line})'
                if root == 'os' and (a.name in DENY_ATTRS or a.name.startswith(('spawn', 'exec'))):
                    return f'os.{a.name} is not allowed (line {line})'
        elif isinstance(n, ast.Name):
            if n.id in DENY_NAMES and id(n) not in fine:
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
    resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024,) * 2)    # address space only; real RAM is watched in run_job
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


def ws_path(wsid):
    return os.path.join(WS_ROOT, wsid) if isinstance(wsid, str) and WS_ID.match(wsid) else None


def ws_files(path):
    """Regular files of a workspace: (name, full path, size, modified)."""
    out = []
    try:
        for e in os.scandir(path):
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                out.append((e.name, e.path, st.st_size, st.st_mtime))
    except OSError:
        pass
    return out


def ws_reap():
    """Forgets workspaces not used for an hour and keeps the rest within a few dozen chats and about 200 MB."""
    try:
        os.makedirs(WS_ROOT, mode=0o700, exist_ok=True)
        now, spaces = time.time(), []
        for e in os.scandir(WS_ROOT):
            if not e.is_dir(follow_symlinks=False):
                continue
            mt = e.stat().st_mtime
            if now - mt > WS_TTL:
                shutil.rmtree(e.path, ignore_errors=True)
                continue
            spaces.append((mt, e.path, sum(f[2] for f in ws_files(e.path))))
        spaces.sort()
        total = sum(s[2] for s in spaces)
        while spaces and (len(spaces) > WS_MAX_SPACES or total > WS_MAX_TOTAL):
            _, p, sz = spaces.pop(0)
            shutil.rmtree(p, ignore_errors=True)
            total -= sz
    except OSError:
        pass


def ws_save(path, attached, made):
    """Keeps the files the user attached (name, data) and the files the program saved in out/ (name, source path); trims to the limits."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    for nm, data in attached:
        with open(os.path.join(path, nm), 'wb') as f:
            f.write(data)
    for nm, src in made:
        shutil.copyfile(src, os.path.join(path, nm))
    files = sorted(ws_files(path), key=lambda f: f[3])      # oldest first
    total = sum(f[2] for f in files)
    while files and (len(files) > WS_MAX_FILES or total > WS_MAX_BYTES):
        nm, p, sz, _ = files.pop(0)
        try:
            os.remove(p)
        except OSError:
            pass
        total -= sz
    os.utime(path, None)


def run_job(code, stdin_text='', inputs=None, wsid=None, cancel=None, lang='python'):
    work = tempfile.mkdtemp(prefix='job-')
    t0 = time.time()
    try:
        out_dir = os.path.join(work, 'out')
        os.makedirs(out_dir)
        in_dir = os.path.join(work, 'in')
        os.makedirs(in_dir)
        wspath = ws_path(wsid)
        if wspath:
            ws_reap()
            for nm, src, size, _ in ws_files(wspath):       # files from earlier runs of this chat come first ...
                try:
                    shutil.copyfile(src, os.path.join(in_dir, nm))
                except OSError:
                    pass
        attached = clean_inputs(inputs)
        for nm, data in attached:                           # ... and what the user attached now wins over them
            with open(os.path.join(in_dir, nm), 'wb') as f:
                f.write(data)
        with open(os.path.join(work, '.stdin'), 'w', encoding='utf-8') as f:
            f.write(stdin_text[:MAX_STDIN])
        env = {
            'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': work, 'TMPDIR': work, 'LANG': 'C.UTF-8',
            'PYTHONIOENCODING': 'utf-8', 'PYTHONDONTWRITEBYTECODE': '1', 'MPLBACKEND': 'Agg',
            'MPLCONFIGDIR': MPL_CACHE, 'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1',
            'MKL_NUM_THREADS': '1', 'NUMEXPR_NUM_THREADS': '1',
        }
        if lang == 'python':
            with open(os.path.join(work, 'main.py'), 'w', encoding='utf-8') as f:
                f.write(code)
            argv, pre = [sys.executable, '-I', RUNNER, 'main.py'], limits
        else:
            argv, env = langs.command(lang, work, code)
            pre = langs.lock(work, WALL)
        so, se = os.path.join(work, '.stdout'), os.path.join(work, '.stderr')
        timed_out = over_memory = False
        peak = 0
        with open(so, 'wb') as fo, open(se, 'wb') as fe, open(os.path.join(work, '.stdin'), 'rb') as fi:
            p = subprocess.Popen(argv, cwd=work, env=env, stdin=fi,
                                 stdout=fo, stderr=fe, preexec_fn=pre, start_new_session=True)
            end_at = time.time() + WALL
            while True:                                     # short steps: watch memory, the clock and a cancelled run
                try:
                    p.wait(timeout=0.1)
                    break
                except subprocess.TimeoutExpired:
                    stop = bool(cancel is not None and cancel.is_set())
                    used, pids = job_memory_mb(p.pid)
                    peak = max(peak, used)
                    over_memory = used > MEMORY_MB
                    if stop or over_memory or time.time() >= end_at:
                        timed_out = not stop and not over_memory
                        for pid in pids:
                            try:
                                os.kill(pid, 9)
                            except OSError:
                                pass
                        try:
                            os.killpg(p.pid, 9)
                        except OSError:
                            pass
                        p.wait()
                        break
        if lang != 'python':
            langs.clean_up(work)
        files, total, made = [], 0, []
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
            safe = re.sub(r'[^\w.\- ]', '_', entry.name)[:80] or 'file'
            files.append({'name': safe, 'size': len(data), 'b64': base64.b64encode(data).decode()})
            made.append((safe, entry.path))
        out_text, cut1 = read_text(so)
        err_text, cut2 = read_text(se)
        if over_memory:
            err_text += '\n[Stopped: the program passed the memory limit of %d MB. Use less data, read files in pieces, or make smaller images.]' % MEMORY_MB
        elif p.returncode in (-9, -11) and not timed_out:     # killed from outside, or crashed
            err_text += '\n[The program was stopped by the system (out of memory or a crash).]'
        elif p.returncode == -24:
            err_text += '\n[The program used up its processing time.]'
        res = {'ok': True, 'stdout': out_text, 'stderr': err_text, 'exit': p.returncode, 'timedOut': timed_out, 'truncated': cut1 or cut2,
               'ms': int((time.time() - t0) * 1000), 'files': files, 'peakMB': peak, 'memoryExceeded': over_memory}
        if wspath:
            try:
                ws_save(wspath, attached, made)
                res['workspace'] = [{'name': n, 'size': s} for n, _, s, _ in sorted(ws_files(wspath))][:WS_MAX_FILES]
            except OSError:
                app.logger.exception('workspace save failed')
        return res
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


def extra_libs():
    out = []
    for pip_name, mod in EXTRA_LIBS.items():
        try:
            _md.version(pip_name)
            out.append(mod)
        except Exception:
            pass
    return out


def authed():
    return bool(KEY) and hmac.compare_digest(request.headers.get('X-Sandbox-Key', ''), KEY)


@app.get('/')
def home():
    return 'Python sandbox. Nothing to see here.'


@app.route('/ping', methods=['GET', 'HEAD'])
def ping():
    # Empty body on purpose: an uptime checker (cron-job.org stops at a small response size) must never receive more than headers from here.
    return Response(status=204, headers={'Cache-Control': 'no-store'})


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
    lang = str(body.get('lang') or 'python').lower()
    lang = langs.ALIASES.get(lang, lang)
    if lang == 'python':
        why = check(code)
    else:
        why = '' if lang in langs.available() else 'that language is not available on this sandbox'
    if why:
        return jsonify(ok=True, blocked=why, stdout='', stderr='', exit=None, timedOut=False, truncated=False, ms=0, files=[])
    if not gate.acquire(timeout=20):
        return jsonify(ok=False, error='The sandbox is busy. Try again in a moment.'), 429
    # Long runs (up to WALL seconds): the answer is streamed. The headers go out at once and a space is sent every few seconds so no proxy or
    # client gives up while the program works (leading spaces are harmless JSON). If the caller hangs up, the program is stopped.
    cancel, box = threading.Event(), {}

    def work():
        try:
            box['r'] = run_job(code, stdin_text if isinstance(stdin_text, str) else '', body.get('inputs'), body.get('ws'), cancel, lang)
        except Exception:  # never leak details
            app.logger.exception('job failed')
            box['r'] = {'ok': False, 'error': 'The sandbox could not run that.'}
        finally:
            gate.release()

    t = threading.Thread(target=work, daemon=True)
    t.start()

    def gen():
        try:
            while t.is_alive():
                t.join(5)
                if t.is_alive():
                    yield b' '
            yield json.dumps(box.get('r') or {'ok': False, 'error': 'The sandbox could not run that.'}).encode('utf-8')
        finally:
            if t.is_alive():
                cancel.set()

    return Response(gen(), mimetype='application/json', headers={'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'})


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
    return jsonify(ok=True, python='%d.%d.%d' % sys.version_info[:3], libs=lib_versions(), more=extra_libs(), langs=langs.available(),
                   limits={'seconds': WALL, 'memoryMB': MEMORY_MB, 'files': MAX_FILES, 'inputs': MAX_INPUTS, 'workspaceMinutes': WS_TTL // 60, 'workspaceFiles': WS_MAX_FILES},
                   helpers=['web.search', 'web.read', 'web.text', 'web.research', 'web.json', 'web.save', 'web.show'])


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5055')))
