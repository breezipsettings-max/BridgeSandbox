"""Runs ONE job's main.py inside the sandbox process.

Started by app.py as:  python -I runner.py main.py   (cwd = the job's throwaway folder)
It limits the network, gives web requests browser-like headers, then runs main.py.
"""
import ipaddress
import runpy
import socket
import sys
import traceback

# The "old trick": send browser-like headers so ordinary public web pages do not refuse a Python client.
# (It does not log in anywhere, hide the server's address, or get past real bot protection.)
HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': '*/*',
    'Accept-Language': 'en-US,en;q=0.9',
    'Cache-Control': 'no-cache',
}
MAX_CONNECTS = 40          # most outgoing connections one job may open
WEB_PORTS = (80, 443)      # the only ports a job may connect to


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


def main():
    lock_network()
    browser_headers()
    path = sys.argv[1]
    sys.argv = [path]
    try:
        runpy.run_path(path, run_name='__main__')
    except SystemExit:
        raise
    except BaseException as e:  # show only the user's own frames
        tb = e.__traceback__
        while tb and not tb.tb_frame.f_code.co_filename.endswith(path):
            tb = tb.tb_next
        traceback.print_exception(type(e), e, tb if not isinstance(e, SyntaxError) else None)
        if isinstance(e, EOFError):
            print('\nNote: this sandbox has no keyboard, so input() has nothing to read. '
                  'Use fixed values in the code instead of input().', file=sys.stderr)
        sys.exit(1)


main()
