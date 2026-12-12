"""Web helpers for programs that run in the sandbox.      import web

    web.search("text", n=8)          list of {title, url, snippet}     (DuckDuckGo; Wikipedia if that finds nothing)
    web.read(url, max_chars=6000)    {fetched, title, text, links, error}   one public page: HTML, text, JSON or PDF (print(page) shows the text; links are only counted)
    web.text(url, max_chars=6000)    just the page text (or a short error message)
    web.research("question", pages=3, chars=2500)   search, then read the top pages in parallel; prints and returns the sources
    web.json(url)                    data from a public JSON API (python dict / list)
    web.save(url, "name.ext")        downloads a public file (image, PDF, CSV...) into out/ and returns its path
    web.show(results)                prints a search result list neatly

Only public websites on ports 80 and 443. It reads text only: no JavaScript, no logins. Some sites refuse automated visitors.
"""
import json as _json
import os as _os
import re as _re
import sys as _sys
from concurrent.futures import ThreadPoolExecutor as _Pool

_here = _os.path.dirname(_os.path.abspath(__file__))
if _here not in _sys.path:
    _sys.path.append(_here)
import fetcher as _f   # noqa: E402  (same address checks and page reader the Web agent uses)


def search(query, n=8):
    r = _f.search(query, n)
    if not r.get('ok'):
        print('[web.search] ' + str(r.get('error') or 'no results'))
    return r.get('results', [])


class Page(dict):
    """What web.read() returns: still a normal dict (page['text'], page['links'], page['title']...), but print(page) shows the
    text in readable lines and only COUNTS the links, so a program that prints the whole result does not flood its own output."""
    def __str__(self):
        links = self.get('links') or []
        head = '[page] %s | status %s | %s' % (self.get('title') or '(no title)', self.get('status', '?'), self.get('url', ''))
        if not self.get('fetched'):
            return head + '\n[could not read: %s]' % self.get('error')
        return head + '\n\n' + str(self.get('text') or '') + ('\n\n[%d links on this page: use page["links"] to see them]' % len(links) if links else '')

    def __repr__(self):
        d = dict(self)
        links = d.pop('links', None) or []
        r = dict.__repr__(d)
        return r[:-1] + (", 'links': <%d links>}" % len(links) if links else '}')


def read(url, max_chars=6000):
    return Page(_f.fetch(url, max_chars))


def text(url, max_chars=6000):
    r = _f.fetch(url, max_chars)
    return r.get('text') if r.get('fetched') else '[could not read %s: %s]' % (url, r.get('error'))


def show(results):
    for i, r in enumerate(results or [], 1):
        print('%d. %s\n   %s\n   %s' % (i, r.get('title', ''), r.get('url', ''), r.get('snippet', '')))


def research(question, pages=3, chars=2500):
    """Search, open the best few pages at the same time, print what they say, and return [{title, url, text}]."""
    hits = search(question, 8)
    pages = max(1, min(int(pages), 5))
    picks, seen = [], set()
    for h in hits:
        host = _re.sub(r'^https?://(www\.)?', '', h['url']).split('/')[0]
        if host in seen:
            continue
        seen.add(host)
        picks.append(h)
        if len(picks) >= pages:
            break
    def one(h):
        r = _f.fetch(h['url'], chars)
        return {'title': (r.get('title') or h['title']), 'url': r.get('url') or h['url'],
                'text': r.get('text') if r.get('fetched') else '[could not read: %s]' % r.get('error'), 'snippet': h.get('snippet', '')}
    with _Pool(max_workers=max(1, len(picks))) as ex:
        out = list(ex.map(one, picks))
    for i, o in enumerate(out, 1):
        print('=== SOURCE %d: %s\n%s\n%s\n' % (i, o['title'], o['url'], o['text']))
    if not out:
        print('[web.research] nothing found for: ' + str(question))
    return out


def json(url):
    ok, why = _f.check_url(url)
    if not ok:
        raise ValueError(why)
    return _json.loads(_f._http(url.strip(), timeout=20, accept='application/json,*/*;q=0.5'))


def save(url, name=None, max_mb=8):
    """Download a public file into out/ so it appears as a download (or so other code can open it). Returns the path."""
    raw, ctype, final = _f.download(url, int(max_mb) * 1048576)
    if not name:
        name = _re.sub(r'[^\w.\-]', '_', final.split('?')[0].rstrip('/').split('/')[-1])[:60] or 'download'
    name = _re.sub(r'[^\w.\- ]', '_', _os.path.basename(str(name)))[:80] or 'download'
    _os.makedirs('out', exist_ok=True)
    path = _os.path.join('out', name)
    with open(path, 'wb') as fh:
        fh.write(raw)
    print('[web.save] %s (%d bytes, %s)' % (path, len(raw), ctype or 'unknown type'))
    return path
