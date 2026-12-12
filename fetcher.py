"""Reads ONE web page for the chat site's Web agent and prints a JSON result.

Started by index.py as:  python -I fetcher.py <url>   (empty environment, CPU and memory limits, no files)
It can only make normal web connections (ports 80 and 443) to PUBLIC addresses. The check happens at
connection time, so it also holds for redirects and for names that point to private addresses.
It reads text only (HTML or plain text), never runs JavaScript, never logs in, never clicks anything.
"""
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from html.parser import HTMLParser

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'identity',
    'Cache-Control': 'no-cache',
}
PORTS = (80, 443)        # the only ports a page may be fetched from
MAX_BYTES = 1000000      # bytes downloaded
MAX_TEXT = 8000          # characters of page text returned
MAX_LINKS = 30
MAX_REDIRECTS = 5
TIMEOUT = 10             # seconds per network step
OK_TYPES = ('text/html', 'application/xhtml+xml', 'text/plain', 'text/markdown', 'application/json')


def ip_ok(ip):
    """True only for public internet addresses."""
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


def check_url(url):
    """(True, '') if the address is a plain public web address, else (False, reason for the AI)."""
    if not isinstance(url, str) or not url.strip():
        return False, 'No address given.'
    url = url.strip()
    if len(url) > 2000 or re.search(r'[\s\x00-\x1f\x7f]', url):
        return False, 'That is not a usable web address.'
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        return False, 'That is not a usable web address.'
    if p.scheme not in ('http', 'https'):
        return False, 'Only http and https addresses can be opened.'
    if not p.hostname:
        return False, 'That address has no website name.'
    if p.username or p.password:
        return False, 'Addresses with a login inside are not allowed.'
    if port is not None and port not in PORTS:
        return False, 'Only normal web ports (80 and 443) are allowed.'
    try:
        if not ip_ok(ipaddress.ip_address(p.hostname)):
            return False, 'Private or internal addresses are blocked.'
    except ValueError:
        pass  # a name, not a number: it is checked again when the connection is made
    return True, ''


def lock_network():
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    used = [0]

    def check(sock, addr):
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or sock.type != socket.SOCK_STREAM:
            raise PermissionError('only normal web connections are allowed')
        try:
            ip = ipaddress.ip_address(addr[0])
        except ValueError:
            raise PermissionError('connect by address only')
        if not ip_ok(ip):
            raise PermissionError('private or internal addresses are blocked')
        if addr[1] not in PORTS:
            raise PermissionError('only ports 80 and 443 are allowed')
        used[0] += 1
        if used[0] > 12:
            raise PermissionError('too many connections')

    def connect(self, addr):
        check(self, addr)
        return real_connect(self, addr)

    def connect_ex(self, addr):
        check(self, addr)
        return real_connect_ex(self, addr)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex


VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}
DROP = {'script', 'style', 'noscript', 'template', 'svg', 'canvas', 'iframe', 'object', 'embed', 'select', 'option'}
AUX = {'nav', 'footer', 'aside'}   # menus and boilerplate: their text is left out, their links come last
BLOCK = {'p', 'div', 'br', 'li', 'tr', 'ul', 'ol', 'table', 'section', 'article', 'header', 'main', 'pre', 'blockquote',
         'hr', 'dt', 'dd', 'dl', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'figure', 'figcaption', 'details', 'summary'}
HIDDEN = re.compile(r'display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])|opacity\s*:\s*0(?![.\d])', re.I)


class Extract(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.stack = []          # (tag, kind) kind: None, 'hide' or 'aux'
        self.hide = 0
        self.aux = 0
        self.parts = []
        self.title = ''
        self.in_title = False
        self.cur = None          # link being read: [url, [text parts], is_aux]
        self.links, self.aux_links, self.seen = [], [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'title':
            self.in_title = True
        if tag in BLOCK:
            self.parts.append('\n')
        if tag in VOID:
            return
        kind = None
        if tag in DROP or 'hidden' in a or (a.get('aria-hidden') or '').lower() == 'true' or HIDDEN.search(a.get('style') or ''):
            kind = 'hide'
        elif tag in AUX:
            kind = 'aux'
        self.stack.append((tag, kind))
        if kind == 'hide':
            self.hide += 1
        elif kind == 'aux':
            self.aux += 1
        if tag == 'a' and not self.hide and a.get('href'):
            self.cur = [a['href'].strip(), [], self.aux > 0]

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False
        if tag in BLOCK:
            self.parts.append('\n')
        if tag in VOID:
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                for _, kind in self.stack[i:]:
                    if kind == 'hide':
                        self.hide -= 1
                    elif kind == 'aux':
                        self.aux -= 1
                del self.stack[i:]
                break
        if tag == 'a' and self.cur:
            self.finish_link()

    def finish_link(self):
        href, bits, is_aux = self.cur
        self.cur = None
        if not href or href.startswith('#') or re.match(r'(?i)(javascript|mailto|tel|data):', href):
            return
        try:
            full = urllib.parse.urljoin(self.base, href).split('#')[0]
        except ValueError:
            return
        if not re.match(r'https?://', full) or full in self.seen or len(full) > 500:
            return
        self.seen.add(full)
        text = re.sub(r'\s+', ' ', ''.join(bits)).strip()[:80] or urllib.parse.urlsplit(full).path[:60] or full
        (self.aux_links if is_aux else self.links).append({'text': text, 'url': full})

    def handle_data(self, data):
        if self.in_title:
            self.title += data
            return
        if self.hide:
            return
        if self.cur is not None:
            self.cur[1].append(data)
        if not self.aux:
            self.parts.append(data)

    def result(self):
        text = ''.join(self.parts)
        text = re.sub(r'[ \t\r\f\v ]+', ' ', text)
        text = '\n'.join(line.strip() for line in text.split('\n'))
        text = re.sub(r'\n{3,}', '\n\n', text).strip()
        return re.sub(r'\s+', ' ', self.title).strip()[:200], text, (self.links + self.aux_links)[:MAX_LINKS]


class Redir(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in ('http', 'https'):
            raise urllib.error.HTTPError(newurl, code, 'redirect to a non-web address', headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def decode(data, ctype_header, ctype_params):
    enc = ''
    m = re.search(r'charset\s*=\s*["\']?([\w.-]+)', ctype_params or '', re.I)
    if m:
        enc = m.group(1)
    if not enc:
        m = re.search(rb'<meta[^>]+charset\s*=\s*["\']?([\w.-]+)', data[:3000], re.I)
        if m:
            enc = m.group(1).decode('ascii', 'ignore')
    try:
        return data.decode(enc or 'utf-8', 'replace')
    except LookupError:
        return data.decode('utf-8', 'replace')


def fetch(url):
    ok, why = check_url(url)
    if not ok:
        return {'fetched': False, 'error': why}
    url = url.strip()
    opener = urllib.request.build_opener(Redir)
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308):
            return {'fetched': False, 'status': e.code, 'url': url, 'error': 'The page redirected too many times, or to an address that is not allowed.'}
        hint = ' It may refuse automated visitors.' if e.code in (401, 403, 429) else ''
        return {'fetched': False, 'status': e.code, 'url': url, 'error': 'The page answered with error %d.%s' % (e.code, hint)}
    except urllib.error.URLError as e:
        r = e.reason
        if isinstance(r, PermissionError):
            return {'fetched': False, 'url': url, 'error': 'That address is not allowed (only public websites on the normal web ports).'}
        if isinstance(r, socket.gaierror):
            return {'fetched': False, 'url': url, 'error': 'That website name was not found.'}
        if isinstance(r, (socket.timeout, TimeoutError)):
            return {'fetched': False, 'url': url, 'error': 'The page took too long to answer.'}
        return {'fetched': False, 'url': url, 'error': 'Could not open that page.'}
    except (socket.timeout, TimeoutError):
        return {'fetched': False, 'url': url, 'error': 'The page took too long to answer.'}
    except Exception:
        return {'fetched': False, 'url': url, 'error': 'Could not open that page.'}
    final = resp.geturl()
    status = getattr(resp, 'status', 200)
    ctype = (resp.headers.get('Content-Type') or '').split(';')[0].strip().lower()
    if ctype and ctype not in OK_TYPES:
        return {'fetched': False, 'status': status, 'url': final, 'type': ctype,
                'error': 'That is not a web page or text file (it is %s). Only web pages and plain text can be read.' % ctype}
    params = (resp.headers.get('Content-Type') or '').partition(';')[2]
    try:
        raw = resp.read(MAX_BYTES + 1)
    except Exception:
        return {'fetched': False, 'status': status, 'url': final, 'error': 'The page stopped answering while it was being read.'}
    cut_download = len(raw) > MAX_BYTES
    raw = raw[:MAX_BYTES]
    if (resp.headers.get('Content-Encoding') or '').lower() in ('gzip', 'x-gzip'):
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_BYTES * 2)
        except Exception:
            return {'fetched': False, 'status': status, 'url': final, 'error': 'The page could not be decoded.'}
    body = decode(raw, ctype, params)
    if ctype in ('text/html', 'application/xhtml+xml', ''):
        p = Extract(final)
        try:
            p.feed(body)
            p.close()
        except Exception:
            pass
        title, text, links = p.result()
    else:
        title, text, links = '', re.sub(r'\n{3,}', '\n\n', body).strip(), []
    truncated = cut_download or len(text) > MAX_TEXT
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT].rsplit(None, 1)[0] if re.search(r'\s', text[MAX_TEXT - 200:MAX_TEXT]) else text[:MAX_TEXT]
    if not text:
        return {'fetched': False, 'status': status, 'url': final, 'title': title,
                'error': 'The page has no readable text (it may need JavaScript, or it is empty).'}
    return {'fetched': True, 'status': status, 'url': final, 'title': title, 'type': ctype or 'text/html',
            'text': text, 'truncated': truncated, 'links': links}


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else ''
    lock_network()
    try:
        out = fetch(url)
    except Exception:
        out = {'fetched': False, 'error': 'Could not open that page.'}
    sys.stdout.write(json.dumps(out, ensure_ascii=False))


if __name__ == '__main__':
    main()
