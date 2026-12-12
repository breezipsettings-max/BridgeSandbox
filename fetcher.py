"""Reads ONE web page, or runs ONE web search, for the chat site and prints a JSON result.

Started by index.py as:  python -I fetcher.py <url> [max_chars]      (reads a page: HTML, text, JSON or PDF)
                         python -I fetcher.py --search <words> [n]   (searches the web)
(empty environment, CPU and memory limits, no files). The sandbox's web.py helper imports this file too.
It can only make normal web connections (ports 80 and 443) to PUBLIC addresses. The check happens at
connection time, so it also holds for redirects and for names that point to private addresses.
It reads text only, never runs JavaScript, never logs in, never clicks anything.
"""
import io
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
    'Accept': 'text/html,application/xhtml+xml,application/pdf,text/plain;q=0.9,*/*;q=0.5',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'identity',
    'Cache-Control': 'no-cache',
}
PORTS = (80, 443)        # the only ports a page may be fetched from
MAX_BYTES = 2500000      # bytes downloaded
MAX_TEXT = 8000          # characters of page text returned when nothing else is asked
HARD_TEXT = 30000        # most characters of page text ever returned
MAX_PDF_PAGES = 40
MAX_LINKS = 30
MAX_REDIRECTS = 5
TIMEOUT = 10             # seconds per network step
OK_TYPES = ('text/html', 'application/xhtml+xml', 'text/plain', 'text/markdown', 'application/json', 'text/csv', 'text/xml',
            'application/xml', 'application/rss+xml', 'application/atom+xml', 'application/pdf')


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


def pdf_text(raw):
    """(title, text) of a PDF with a text layer. Scanned pictures have none."""
    try:
        from pypdf import PdfReader
    except Exception:
        return '', ''
    try:
        rd = PdfReader(io.BytesIO(raw))
        parts = []
        for i, pg in enumerate(rd.pages[:MAX_PDF_PAGES]):
            t = (pg.extract_text() or '').strip()
            if t:
                parts.append('[page %d]\n%s' % (i + 1, t))
            if sum(len(x) for x in parts) > HARD_TEXT * 2:
                break
        title = ''
        try:
            title = str((rd.metadata or {}).get('/Title') or '')
        except Exception:
            pass
        return title.strip()[:200], '\n\n'.join(parts)
    except Exception:
        return '', ''


def fetch(url, max_chars=None):
    max_text = max(500, min(int(max_chars or MAX_TEXT), HARD_TEXT))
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
                'error': 'That is not a web page or text file (it is %s). Only web pages, PDFs and plain text can be read.' % ctype}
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
    if ctype == 'application/pdf':
        title, text = pdf_text(raw)
        links = []
    elif ctype in ('text/html', 'application/xhtml+xml', ''):
        p = Extract(final)
        try:
            p.feed(decode(raw, ctype, params))
            p.close()
        except Exception:
            pass
        title, text, links = p.result()
    else:
        title, text, links = '', re.sub(r'\n{3,}', '\n\n', decode(raw, ctype, params)).strip(), []
    truncated = cut_download or len(text) > max_text
    if len(text) > max_text:
        text = text[:max_text].rsplit(None, 1)[0] if re.search(r'\s', text[max_text - 200:max_text]) else text[:max_text]
    if not text:
        return {'fetched': False, 'status': status, 'url': final, 'title': title,
                'error': 'The page has no readable text (it may need JavaScript, or it is empty, or it is a scanned PDF).'}
    return {'fetched': True, 'status': status, 'url': final, 'title': title, 'type': ctype or 'text/html',
            'text': text, 'truncated': truncated, 'links': links}


# ---------------------------------------------------------------- web search
def _http(url, data=None, timeout=TIMEOUT, accept=None, ua=None):
    """Plain text of one address (search and JSON data). Same public-address rules as everything else here."""
    h = dict(HEADERS)
    if accept:
        h['Accept'] = accept
    if ua:
        h['User-Agent'] = ua
    if data:
        h['Content-Type'] = 'application/x-www-form-urlencoded'
    resp = urllib.request.build_opener(Redir).open(urllib.request.Request(url, data=data, headers=h), timeout=timeout)
    return resp.read(700000).decode('utf-8', 'replace')


def download(url, max_bytes=8 * 1024 * 1024):
    """(bytes, content_type, final_url) of one public address, any file type, up to max_bytes. Raises ValueError with a plain reason."""
    ok, why = check_url(url)
    if not ok:
        raise ValueError(why)
    h = dict(HEADERS, Accept='*/*')
    resp = urllib.request.build_opener(Redir).open(urllib.request.Request(url.strip(), headers=h), timeout=20)
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError('That file is bigger than %d MB.' % (max_bytes // 1048576))
    return raw, (resp.headers.get('Content-Type') or '').split(';')[0].strip().lower(), resp.geturl()


def _plain(h):
    h = re.sub(r'<[^>]*>', '', h or '')
    h = h.replace('&amp;', '&').replace('&quot;', '"').replace('&#x27;', "'").replace('&#39;', "'").replace('&lt;', '<').replace('&gt;', '>')
    return re.sub(r'\s+', ' ', h).strip()


def _unwrap(href):
    """DuckDuckGo wraps every result address in a redirect: pull the real one out."""
    href = (href or '').replace('&amp;', '&')
    m = re.search(r'[?&]uddg=([^&]+)', href)
    if m:
        try:
            href = urllib.parse.unquote(m.group(1))
        except Exception:
            return ''
    if href.startswith('//'):
        href = 'https:' + href
    if not re.match(r'https?://', href) or 'duckduckgo.com/y.js' in href or re.match(r'https?://duckduckgo\.com/?\?', href):
        return ''
    return href


def _parse_ddg_html(html, n):
    out = []
    for m in re.finditer(r'<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)</a>(?:[\s\S]*?class="result__snippet"[^>]*>([\s\S]*?)</a>)?', html):
        url = _unwrap(m.group(1))
        if url:
            out.append({'title': _plain(m.group(2))[:140], 'url': url, 'snippet': _plain(m.group(3))[:300]})
        if len(out) >= n:
            break
    return out


def _parse_ddg_lite(html, n):
    out = []
    links = re.findall(r"<a[^>]*href=\"([^\"]+)\"[^>]*class=['\"]result-link['\"][^>]*>([\s\S]*?)</a>", html)
    if not links:   # attribute order differs between page versions
        links = [(m[0], m[1]) for m in re.findall(r"<a[^>]*class=['\"]result-link['\"][^>]*href=\"([^\"]+)\"[^>]*>([\s\S]*?)</a>", html)]
    snips = re.findall(r"class=['\"]result-snippet['\"][^>]*>([\s\S]*?)</td>", html)
    for i, (href, title) in enumerate(links):
        url = _unwrap(href)
        if url:
            out.append({'title': _plain(title)[:140], 'url': url, 'snippet': _plain(snips[i] if i < len(snips) else '')[:300]})
        if len(out) >= n:
            break
    return out


def _wiki(q, n):
    j = json.loads(_http('https://en.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=%d&srsearch=%s' % (n, urllib.parse.quote(q))))
    return [{'title': x['title'], 'url': 'https://en.wikipedia.org/wiki/' + urllib.parse.quote(x['title'].replace(' ', '_')),
             'snippet': _plain(x.get('snippet', ''))[:300]} for x in (j.get('query', {}).get('search') or [])][:n]


def _b64url(u):
    import base64
    u = u[2:] if u.startswith('a1') else u
    try:
        return base64.urlsafe_b64decode(u + '=' * (-len(u) % 4)).decode('utf-8', 'replace')
    except Exception:
        return ''


def _unwrap_any(href):
    """Search engines wrap result addresses (DuckDuckGo uddg=, Bing u=a1<base64> or url=): return the real address."""
    href = (href or '').replace('&amp;', '&').strip()
    if re.match(r'https?://(www\.)?bing\.com/ck/a', href):
        m = re.search(r'[?&]u=([^&]+)', href)
        href = _b64url(urllib.parse.unquote(m.group(1))) if m else ''
    m = re.match(r'https?://(www\.)?bing\.com/news/apiclick\.aspx', href)
    if m:
        m2 = re.search(r'[?&]url=([^&]+)', href)
        href = urllib.parse.unquote(m2.group(1)) if m2 else ''
    href = _unwrap(href) if href else ''
    return href if re.match(r'https?://', href) and 'bing.com/search' not in href else ''


def _parse_bing(html, n):
    out = []
    for blk in re.findall(r'<li class="b_algo"[\s\S]*?</li>', html):
        m = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)</a>', blk)
        if not m:
            continue
        url = _unwrap_any(m.group(1))
        sn = re.search(r'<p[^>]*>([\s\S]*?)</p>', blk)
        if url:
            out.append({'title': _plain(m.group(2))[:140], 'url': url, 'snippet': _plain(sn.group(1) if sn else '')[:300]})
        if len(out) >= n:
            break
    return out


def _parse_mojeek(html, n):
    out = []
    for blk in re.findall(r'<li[^>]*>[\s\S]*?</li>', html):
        m = re.search(r'<a[^>]*class="title"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)</a>', blk) or \
            (lambda x: (x and (x.group(1), x.group(2))) or None)(re.search(r'<a[^>]*href="([^"]+)"[^>]*class="title"[^>]*>([\s\S]*?)</a>', blk))
        if not m:
            continue
        href, title = (m.group(1), m.group(2)) if hasattr(m, 'group') else m
        sn = re.search(r'<p class="s"[^>]*>([\s\S]*?)</p>', blk)
        if re.match(r'https?://', href):
            out.append({'title': _plain(title)[:140], 'url': href, 'snippet': _plain(sn.group(1) if sn else '')[:300]})
        if len(out) >= n:
            break
    return out


def _parse_rss(xml, n):
    out = []
    for it in re.findall(r'<item>[\s\S]*?</item>', xml):
        t = re.search(r'<title>([\s\S]*?)</title>', it)
        l = re.search(r'<link>([\s\S]*?)</link>', it)
        d = re.search(r'<description>([\s\S]*?)</description>', it)
        if not (t and l):
            continue
        url = _unwrap_any(re.sub(r'<!\[CDATA\[|\]\]>', '', l.group(1)).strip())
        if not url and 'news.google.com' in l.group(1):
            url = l.group(1).strip()
        title = _plain(re.sub(r'<!\[CDATA\[|\]\]>', '', t.group(1)))
        sn = _plain(_plain(re.sub(r'<!\[CDATA\[|\]\]>', '', d.group(1))) if d else '')
        if url:
            out.append({'title': title[:140], 'url': url, 'snippet': sn[:300]})
        if len(out) >= n:
            break
    return out


NEWSY = re.compile(r'\b(news|latest|leak|leaks|leaked|rumou?rs?|today|update|updates|released?|announce\w*|breaking|this week)\b', re.I)


def search(query, n=8):
    """{'ok', 'results': [{title, url, snippet}], 'source', 'error'}. Tries DuckDuckGo, Bing, Mojeek, news feeds, then Wikipedia;
    when all fail, the error says what each one answered, so the owner can see why."""
    q = re.sub(r'\s+', ' ', str(query or '')).strip()[:300]
    if not q:
        return {'ok': False, 'results': [], 'source': '', 'error': 'No search text.'}
    n = max(1, min(int(n or 8), 15))
    qq = urllib.parse.quote_plus(q)
    ddg = [
        ('DuckDuckGo', lambda: _parse_ddg_html(_http('https://html.duckduckgo.com/html/', ('q=' + qq).encode()), n)),
        ('DuckDuckGo lite', lambda: _parse_ddg_lite(_http('https://lite.duckduckgo.com/lite/', ('q=' + qq).encode()), n)),
    ]
    web = [
        ('Bing', lambda: _parse_bing(_http('https://www.bing.com/search?setlang=en&q=' + qq), n)),
        ('Mojeek', lambda: _parse_mojeek(_http('https://www.mojeek.com/search?q=' + qq), n)),
    ]
    news = [
        ('Bing News', lambda: _parse_rss(_http('https://www.bing.com/news/search?format=rss&q=' + qq, accept='application/rss+xml,text/xml,*/*;q=0.5'), n)),
        ('Google News', lambda: _parse_rss(_http('https://news.google.com/rss/search?hl=en-US&gl=US&ceid=US:en&q=' + qq, accept='application/rss+xml,text/xml,*/*;q=0.5'), n)),
    ]
    wiki = [('Wikipedia', lambda: _wiki(q, n))]
    tries = (news + ddg + web + wiki) if NEWSY.search(q) else (ddg + web + news + wiki)
    errs = []
    for name, go in tries:
        try:
            res = go()
            if not res:
                errs.append(name + ': no results')
        except urllib.error.HTTPError as e:
            res = []
            errs.append('%s: HTTP %d' % (name, e.code))
        except Exception as e:
            res = []
            r = getattr(e, 'reason', e)
            errs.append('%s: %s' % (name, str(r)[:60] or type(e).__name__))
        if res:
            return {'ok': True, 'results': res, 'source': name, 'error': None}
    return {'ok': False, 'results': [], 'source': '', 'error': 'No results. Every search service failed (' + '; '.join(errs)[:400] + '). Try different words, or open a known page with web.read(url).'}


def main():
    args = sys.argv[1:]
    lock_network()
    try:
        if args and args[0] == '--search':
            out = search(args[1] if len(args) > 1 else '', args[2] if len(args) > 2 else 8)
        else:
            out = fetch(args[0] if args else '', args[1] if len(args) > 1 else None)
    except Exception:
        out = {'fetched': False, 'ok': False, 'error': 'Could not open that page.'}
    sys.stdout.write(json.dumps(out, ensure_ascii=False))


if __name__ == '__main__':
    main()
