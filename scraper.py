"""bugbounty.fyi program + scope extraction."""
import re, time
import requests
from bs4 import BeautifulSoup

BASE = "https://bugbounty.fyi"
UA = {"User-Agent": "Mozilla/5.0 (compatible; xsslab)"}
HOSTS = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)

def _soup(url, tries=3):
    for i in range(tries):
        try:
            r = requests.get(url, headers=UA, timeout=25)
            if r.status_code == 200:
                return BeautifulSoup(r.text, "lxml")
        except Exception:
            time.sleep(1.5 * (i + 1))
    return None

def _slugs_from_sitemap():
    out = set()
    try:
        r = requests.get(f"{BASE}/sitemap.xml", headers=UA, timeout=25)
        maps = [r.text]
        for child in re.findall(r"<loc>([^<]*sitemap[^<]*)</loc>", r.text)[:12]:
            try:
                maps.append(requests.get(child, headers=UA, timeout=25).text)
            except Exception:
                pass
        for m in maps:
            for loc in re.findall(r"<loc>([^<]+)</loc>", m):
                hit = re.search(r"/programs/([^/<\s#?]+)$", loc)
                if hit:
                    out.add(hit.group(1))
    except Exception:
        pass
    return out

def list_programs(pages=15):
    out = {}
    for p in range(1, pages + 1):
        s = _soup(f"{BASE}/programs?kind=bounty&sort=reward&page={p}")
        if not s:
            break
        rows = s.select('a[href*="/programs/"]')
        fresh = 0
        for a in rows:
            href = a["href"]
            slug = href.split("/programs/")[-1].split("#")[0].split("?")[0]
            if not slug or "/" in slug or slug in out:
                continue
            out[slug] = a.get_text(" ", strip=True)[:90]
            fresh += 1
        if fresh == 0:
            break
        time.sleep(0.4)
    for slug in _slugs_from_sitemap():
        out.setdefault(slug, slug.replace("-", " "))
    return out

def program_scope(slug):
    s = _soup(f"{BASE}/programs/{slug}")
    if not s:
        return None
    scope, excluded = [], []
    for box_id, group in [("scope-domain", "domain"), ("scope-api", "api"),
                          ("scope-wildcard", "wildcard"), ("scope-other", "other")]:
        box = s.select_one(f"#{box_id}")
        if not box:
            continue
        for span in box.select("li span.code, li span"):
            val = span.get_text(" ", strip=True)
            if not val or len(val) > 120:
                continue
            scope.append({"asset": val, "group": group})
    det = s.select_one("#scope details")
    if det:
        for li in det.select("li"):
            v = li.get_text(" ", strip=True)
            if v:
                excluded.append(v)
    for entry in scope:
        a = entry["asset"]
        if a.startswith("*."):
            entry["kind"] = "wildcard"
        elif HOSTS.match(a):
            entry["kind"] = "host"
        elif a.startswith("http"):
            entry["kind"] = "url"
        else:
            entry["kind"] = "area"
    return {"scope": scope, "excluded": excluded}

def to_hosts(scope):
    hosts = set()
    for e in scope:
        a = e["asset"].strip().lower()
        if e["kind"] == "wildcard":
            hosts.add(a[2:])
        elif e["kind"] in ("host", "url"):
            hosts.add(a.split("//")[-1].split("/")[0])
    return sorted(h for h in hosts if "." in h)

def discover_urls(host, limit=40, rps_gate=None):
    """Shallow crawl + sitemap/robots harvest."""
    found, seen = set(), set()
    for path in ("/sitemap.xml", "/robots.txt"):
        if rps_gate:
            rps_gate()
        try:
            r = requests.get(f"https://{host}{path}", headers=UA, timeout=12)
            for u in re.findall(r'https?://[^\s"\'<>]+', r.text):
                if host in u and u not in seen:
                    seen.add(u)
                    found.add(u)
        except Exception:
            pass
    queue = [f"https://{host}/"]
    while queue and len(found) < limit:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        if rps_gate:
            rps_gate()
        try:
            r = requests.get(url, headers=UA, timeout=12)
        except Exception:
            continue
        if "html" not in r.headers.get("content-type", ""):
            continue
        for m in re.findall(r'href=["\']([^"\'#]+)', r.text):
            if m.startswith("//"):
                m = "https:" + m
            elif m.startswith("/"):
                m = f"https://{host}{m}"
            if host not in m or m in seen:
                continue
            found.add(m)
            if len(queue) < limit:
                queue.append(m)
            if len(found) >= limit:
                break
    return sorted(found)

COMMON_PARAMS = ["q", "s", "search", "id", "page", "url", "redirect", "next", "return",
                 "callback", "name", "email", "msg", "message", "error", "ref", "file",
                 "path", "view", "lang", "cat", "tag", "sort", "filter", "to", "from",
                 "redirect_uri", "continue", "target", "dest", "link", "u", "p", "v"]