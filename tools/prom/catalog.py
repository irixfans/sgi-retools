"""The published PROM index (prom/index.json beside the images), cached so lookups work offline."""
import json
import os
import tempfile
import urllib.request

CACHE = os.path.join('.cache', 'prom', 'index.json')
URL = 'https://origami-dist.irix.fans/prom/index.json'
FIELDS = ('board', 'version', 'rev', 'part', 'kind', 'name', 'size', 'sha256')


def save(path, data):
    """Write data to path in one rename: a concurrent reader sees the old file or the whole new one, never a partial one."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=os.path.basename(path) + '.')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def rows(path=None, refresh=False, warn=lambda m: None, fetch=True):
    """The index's rows as published (URL included), from the index at path, else the cached copy (fetched once when
    absent unless fetch is false, or with refresh). Empty, with a warning, when there is neither a copy nor a network."""
    explicit = path is not None
    path = path or CACHE
    if not explicit and (refresh or (fetch and not os.path.isfile(path))):
        try:
            with urllib.request.urlopen(URL, timeout=20) as r:
                body = r.read()
            json.loads(body)
            save(path, body)
        except (OSError, ValueError) as e:
            warn('PROM index not fetched (%s)' % e)
    if not os.path.isfile(path) and not explicit:
        return []
    with open(path, encoding='utf-8') as f:
        doc = json.load(f)
    return [p for p in doc.get('proms', []) if p.get('sha256')]


def load(path=None, refresh=False, warn=lambda m: None, fetch=True):
    """sha256 -> row (FIELDS only) of the index; see rows."""
    return {p['sha256']: {k: p.get(k) for k in FIELDS} for p in rows(path, refresh, warn, fetch)}

