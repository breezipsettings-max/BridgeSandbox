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
LIBS = ('numpy, pandas, scipy, scikit-learn, sympy, networkx, matplotlib, seaborn, pillow, python-docx, openpyxl, xlsxwriter, '
        'python-pptx, reportlab, pypdf, requests, beautifulsoup4, lxml, markdown, pyyaml, tabulate, qrcode, dateutil, pytz, and the helper module web')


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
            print('\nNote: module "%s" is not installed here. Installed: %s.' % (getattr(e, 'name', '?'), LIBS), file=sys.stderr)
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
