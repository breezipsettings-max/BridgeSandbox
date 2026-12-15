"""Runs ONE job's main.py inside the sandbox process.

Started by index.py as:  python -I runner.py main.py   (cwd = the job's throwaway folder; in/ holds the user's files, out/ is for results)
It limits the network, gives web requests browser-like headers, then runs main.py like a notebook cell:
  - the value of the LAST line is printed if it is an expression (so `df.head()` shows something)
  - charts are saved into out/ even when the program calls plt.show() or forgets to save them
  - a missing module or a typed-input error gets a plain-words hint
"""
import ast
import ipaddress
import os
import socket
import sys
import traceback
import types

# The "old trick": send browser-like headers so ordinary public web pages do not refuse a Python client.
# (It does not log in anywhere, hide the server's address, or get past real bot protection.)
HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': '*/*',
    'Accept-Language': 'en-US,en;q=0.9',
    'Cache-Control': 'no-cache',
}
MAX_CONNECTS = 60          # most outgoing connections one job may open
WEB_PORTS = (80, 443)      # the only ports a job may connect to
HERE = os.path.dirname(os.path.abspath(__file__))
LIBS = ('numpy, pandas, scipy, scikit-learn, statsmodels, sympy, networkx, matplotlib, seaborn, plotly, pillow, scikit-image, cv2 (opencv), imageio, wordcloud, '
        'python-docx, openpyxl, xlsxwriter, xlrd, python-pptx, reportlab, fpdf2, pypdf, pdfplumber, pymupdf (fitz), requests, beautifulsoup4, lxml, html5lib, '
        'markdown, pyyaml, tabulate, qrcode, dateutil, pytz, rapidfuzz, regex, unidecode, slugify, faker, humanize, shapely, pyarrow, numexpr, joblib, tqdm, '
        'mpmath, sortedcontainers, more_itertools, jinja2, chardet, emoji, and the helper module web (only those marked installed on this server work). '
        'Also: httpx, tenacity, pydantic, attrs, rich, prettytable, markdownify, html2text, ftfy, langdetect, textdistance, jellyfish, num2words, inflect, babel, pycountry, '
        'phonenumbers, stdnum, dateparser, arrow, croniter, holidays, jsonschema, jmespath, jsonpath_ng, json5, orjson, msgpack, xmltodict, defusedxml, lark, email_validator, '
        'filetype, zstandard, py7zr, Crypto (pycryptodome), docx2txt, docxtpl, odf, striprtf, ebooklib, pefile, dnfile, dncil, capstone, elftools, macholib. '
        'Program files (dll exe so dylib): import binlab, then binlab.info("in/x.dll") first; see its docstring (strings, imports, exports, disasm, .NET types and IL). Static only, nothing is run.')   # keep in step with EXTRA_LIBS in index.py


# Libraries that are too big for the free machine, and what to use in their place (shown after a failed import so the AI does not give up or retry)
_NN = ('a small neural network that IS installed: sklearn.neural_network.MLPClassifier or MLPRegressor (hidden_layer_sizes=(64, 32), max_iter=500; '
       'scale the inputs first with sklearn.preprocessing.StandardScaler), or plain numpy. Deep-learning frameworks cannot run on this server.')
INSTEAD = {'keras': _NN, 'tensorflow': _NN, 'torch': _NN, 'torchvision': _NN, 'jax': _NN, 'flax': _NN, 'mxnet': _NN, 'transformers': _NN,
           'xgboost': 'sklearn.ensemble.HistGradientBoostingClassifier / HistGradientBoostingRegressor (the same kind of model, installed)',
           'lightgbm': 'sklearn.ensemble.HistGradientBoostingClassifier / HistGradientBoostingRegressor (the same kind of model, installed)',
           'catboost': 'sklearn.ensemble.HistGradientBoostingClassifier / HistGradientBoostingRegressor (the same kind of model, installed)',
           'spacy': 'plain regex / re, rapidfuzz, langdetect and textdistance for text work (no language models are installed)',
           'nltk': 'plain regex / re, rapidfuzz, langdetect and textdistance for text work (no language data is installed)',
           'textblob': 'plain regex / re, rapidfuzz, langdetect and textdistance for text work (no language data is installed)'}


def lock_network():
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    used = [0]

    def check(sock, addr):
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or sock.type != socket.SOCK_STREAM:
            raise PermissionError('sandbox: only normal web connections are allowed')
        try:
            ip = ipaddress.ip_address(addr[0])
        except ValueError:
            raise PermissionError('sandbox: connect by address only')
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise PermissionError('sandbox: private or internal addresses are blocked')
        if addr[1] not in WEB_PORTS:
            raise PermissionError('sandbox: only ports 80 and 443 are allowed')
        used[0] += 1
        if used[0] > MAX_CONNECTS:
            raise PermissionError('sandbox: too many connections in one run')

    def connect(self, addr):
        check(self, addr)
        return real_connect(self, addr)

    def connect_ex(self, addr):
        check(self, addr)
        return real_connect_ex(self, addr)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex


# ---- second layer of safety: an audit hook (the code check in index.py is the first layer). Once installed it cannot be removed by the program. ----
NEVER = {'subprocess.Popen', 'os.system', 'os.exec', 'os.fork', 'os.forkpty', 'os.posix_spawn', 'os.spawn', 'os.kill', 'os.killpg', 'os.startfile',
         'os.chroot', 'os.setuid', 'os.setgid', 'os.setgroups', 'socket.bind', 'socket.listen', 'pty.spawn', 'webbrowser.open', 'ctypes.call_function_unsafe'}
BAD_SYMBOLS = {'system', 'popen', 'execv', 'execve', 'execvp', 'execvpe', 'execl', 'execle', 'execlp', 'execlpe', 'fork', 'vfork', 'clone', 'posix_spawn',
               'posix_spawnp', 'kill', 'ptrace', 'syscall', 'unshare', 'mount', 'chroot', 'setuid', 'connect', 'bind', 'listen', 'accept', 'socket',
               'sendto', 'dlopen'}
WRITES = {'os.mkdir': (0,), 'os.remove': (0,), 'os.rmdir': (0,), 'os.truncate': (0,), 'os.chmod': (0,), 'os.chown': (0,), 'os.utime': (0,),
          'os.rename': (0, 1), 'os.link': (0, 1), 'os.symlink': (1,), 'os.chdir': (0,), 'shutil.copyfile': (1,), 'shutil.copymode': (1,),
          'shutil.copystat': (1,), 'shutil.copytree': (1,), 'shutil.move': (0, 1), 'shutil.rmtree': (0,), 'shutil.unpack_archive': (1,)}
LISTS = {'os.listdir', 'os.scandir'}
OPEN_FILES = {'/etc/localtime', '/etc/timezone', '/etc/mime.types', '/etc/os-release', '/etc/ld.so.cache', '/etc/magic', '/dev/null', '/dev/zero',
              '/dev/urandom', '/dev/random', '/proc/cpuinfo', '/proc/meminfo', '/proc/self/status', '/proc/self/stat', '/proc/self/cgroup', '/proc/self/maps',
              '/sys/devices/system/cpu/online', '/sys/devices/system/cpu/possible', '/sys/devices/system/cpu/present'}


def install_guard():
    """Blocks, below the level of the code check: starting programs, listening on ports, native-library tricks, reading files outside the
    program's own folder and the installed libraries, writing outside the program's own folder, and connections to private addresses."""
    import site
    import sysconfig
    real = os.path.realpath
    work = real(os.getcwd())
    roots = set()
    paths = sysconfig.get_paths()
    for k in ('stdlib', 'platstdlib', 'purelib', 'platlib'):
        if paths.get(k):
            roots.add(real(paths[k]))
    for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix):
        roots.add(real(p))
    try:
        roots.update(real(p) for p in site.getsitepackages())
    except Exception:
        pass
    roots.update(real(p) for p in ('/usr/lib', '/usr/local/lib', '/usr/share', '/lib', '/lib64', '/etc/ssl', '/etc/pki', '/etc/ca-certificates'))
    roots.discard('/')
    own = {real(os.path.join(HERE, 'web.py')), real(os.path.join(HERE, 'fetcher.py')), real(os.path.join(HERE, 'binlab.py'))}     # `import web` needs these two files and `import binlab` the third, nothing else of the service
    fixed = {real(p) for p in OPEN_FILES} | own
    here = real(HERE)                                 # the service folder: only its LISTING is allowed (Python must list it to find `import web`); reading any file in it except web.py, fetcher.py and binlab.py stays blocked
    roots = tuple(sorted(roots))

    def inside(p, base):
        return p == base or p.startswith(base.rstrip(os.sep) + os.sep)

    def path_of(x):
        if isinstance(x, int) or x is None:
            return None                                  # a file number or the current folder: nothing to check
        try:
            return real(os.fsdecode(os.fspath(x)))
        except Exception:
            return ''                                    # unreadable name: treated as outside

    def can_read(p):
        return inside(p, work) or p in fixed or any(inside(p, r) for r in roots)

    def hook(event, args):
        if event in ('socket.bind', 'socket.listen'):
            raise PermissionError('sandbox: programs cannot open ports')
        if event in NEVER or event.startswith(('os.exec', 'os.spawn')):
            raise PermissionError('sandbox: starting other programs is not allowed')
        if event == 'socket.connect':
            sock, addr = args[0], args[1]
            if not isinstance(addr, tuple) or len(addr) < 2:
                raise PermissionError('sandbox: only normal web connections are allowed')
            try:
                ip = ipaddress.ip_address(addr[0])
            except ValueError:
                raise PermissionError('sandbox: connect by address only')
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if not ip.is_global or addr[1] not in WEB_PORTS:
                raise PermissionError('sandbox: only public web addresses on ports 80 and 443 are allowed')
        elif event == 'open':
            p = path_of(args[0])
            if p is None:
                return
            flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                if not inside(p, work) and p not in ('/dev/null',):
                    raise PermissionError('sandbox: files can only be written in the program\'s own folder (use out/)')
            elif not can_read(p):
                raise PermissionError('sandbox: that file is not available to programs')
        elif event in LISTS:
            p = path_of(args[0])
            if p is not None and p != here and not can_read(p):
                raise PermissionError('sandbox: that folder is not available to programs')
        elif event in WRITES:
            for i in WRITES[event]:
                if i < len(args):
                    p = path_of(args[i])
                    if p is not None and not inside(p, work):
                        raise PermissionError('sandbox: files can only be changed in the program\'s own folder (use out/)')
        elif event == 'sqlite3.connect':
            p = path_of(args[0])
            if p is not None and str(args[0]) != ':memory:' and not inside(p, work):
                raise PermissionError('sandbox: databases can only be opened in the program\'s own folder')
        elif event == 'ctypes.dlsym':
            if len(args) > 1 and str(args[1]) in BAD_SYMBOLS:
                raise PermissionError('sandbox: that native function is not allowed')
        elif event == 'ctypes.dlopen':
            n = args[0] if args else None
            if isinstance(n, str) and os.path.isabs(n):
                p = path_of(n)
                if not any(inside(p, r) for r in roots):
                    raise PermissionError('sandbox: that native library is not allowed')
    sys.addaudithook(hook)


def browser_headers():
    import urllib.request
    op = urllib.request.build_opener()
    op.addheaders = list(HEADERS.items())
    urllib.request.install_opener(op)
    try:
        import requests
        import requests.sessions
        import requests.structures
        requests.sessions.default_headers = lambda: requests.structures.CaseInsensitiveDict(HEADERS)
    except Exception:
        pass


def prepare_charts(src):
    """If the program uses matplotlib or seaborn: make plt.show() save the figures, and return a function that saves the rest at the end."""
    if not any(w in src for w in ('matplotlib', 'pyplot', 'seaborn', 'plt.')):
        return lambda: None
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        from matplotlib.figure import Figure
    except Exception:
        return lambda: None
    real_save = Figure.savefig
    count = [0]

    def savefig(self, *a, **k):
        self._cse_saved = True
        return real_save(self, *a, **k)
    Figure.savefig = savefig

    def save_open():
        for num in list(plt.get_fignums()):
            fig = plt.figure(num)
            if getattr(fig, '_cse_saved', False):
                continue
            count[0] += 1
            try:
                os.makedirs('out', exist_ok=True)
                fig.savefig('out/figure_%d.png' % count[0], dpi=110, bbox_inches='tight')
            except Exception as e:
                print('[could not save figure %d: %s]' % (count[0], e), file=sys.stderr)

    def show(*a, **k):
        save_open()
        plt.close('all')
    plt.show = show
    return save_open


def run_source(src, path):
    """Runs the program as the __main__ module; echoes the value of a last expression like a notebook cell."""
    tree = ast.parse(src, path)
    last = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last = ast.Expression(tree.body.pop().value)
    mod = types.ModuleType('__main__')
    mod.__file__ = path
    sys.modules['__main__'] = mod
    exec(compile(tree, path, 'exec'), mod.__dict__)
    if last is not None:
        val = eval(compile(last, path, 'eval'), mod.__dict__)
        if val is not None and not str(type(val).__module__).startswith('matplotlib'):   # plot objects are not worth printing
            print(repr(val))


def main():
    lock_network()
    browser_headers()
    if HERE not in sys.path:
        sys.path.append(HERE)          # only so that `import web` works; the code check keeps programs away from the service's own files
    path = sys.argv[1]
    sys.argv = [path]
    with open(path, encoding='utf-8') as f:
        src = f.read()
    finish = prepare_charts(src)
    install_guard()
    code = 0
    try:
        run_source(src, path)
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
    except BaseException as e:  # show only the user's own frames
        tb = e.__traceback__
        while tb and not tb.tb_frame.f_code.co_filename.endswith(path):
            tb = tb.tb_next
        traceback.print_exception(type(e), e, tb if not isinstance(e, SyntaxError) else None)
        if isinstance(e, EOFError):
            print('\nNote: nothing can be typed into this program, so input() has nothing to read. '
                  'Use fixed values in the code instead of input() (or ask the site for stdin text).', file=sys.stderr)
        elif isinstance(e, ModuleNotFoundError):
            missing = (getattr(e, 'name', '') or '?').split('.')[0]
            print('\nNote: module "%s" is not installed here. Installed: %s.' % (missing, LIBS), file=sys.stderr)
            if missing in INSTEAD:
                print('Use this instead: %s' % INSTEAD[missing], file=sys.stderr)
        code = 1
    try:
        finish()
    except BaseException:
        pass
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    sys.exit(code)


main()
