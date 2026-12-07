"""bugbounty.fyi program + scope extraction, restricted to web-friendly platforms."""
import re, time
import requests
from bs4 import BeautifulSoup

BASE = "https://bugbounty.fyi"
UA = {"User-Agent": "Mozilla/5.0 (compatible; xsslab)"}
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", re.I)
IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
CONTRACT = re.compile(r"^0x[a-f0-9]{6,}$", re.I)
REPO = re.compile(r"(github\.com|gitlab\.com|bitbucket\.org)", re.I)
PILL = re.compile(r"pill|badge|tag|chip|label", re.I)
DATEY = re.compile(r"^(new|updated|added|ends?)\b", re.I)

ALLOWED = {"hackerone", "sonora", "mantis", "self-hosted"}
PLAT_PAT = [("hackerone", re.compile(r"hacker\s?one", re.I)),
            ("sonora", re.compile(r"so[nr]ona", re.I)),
            ("mantis", re.compile(r"\bmantis\b", re.I)),
            ("self-hosted", re.compile(r"self[\s_-]?hosted", re.I))]
GROUPS = {"domain": "domain", "api": "api", "url": "url", "wildcard": "wildcard",
          "contract": "contract", "contracts": "contract", "source_repo": "repo",
          "source-repo": "repo", "repo": "repo", "android": "android", "ios": "ios"}


def canon(raw):
    """Map any platform string to a canonical allowlist value, or ''."""
    s = (raw or "")[:300]
    for name, pat in PLAT_PAT:
        if pat.search(s):
            return name
    return ""


def _soup(url, tries=3):
    for i in range(tries):
        try:
            r = requests.get(url, headers=UA, timeout=25)
            if r.status_code == 200:
                return BeautifulSoup(r.text, "lxml")
        except Exception:
            time.sleep(1.5 * (i + 1))
    return None


def _card(a):
    """Return (name, platform) or None if the card is not an allowed platform."""
    name = a.get_text(" ", strip=True)[:200]
    platform = ""
    card = a
    for _ in range(4):
        if card.parent is None:
            break
        card = card.parent
        txt = card.get_text(" ", strip=True)
        if "$" in txt or any(p.search(txt) for _, p in PLAT_PAT):
            break
    if card is not None:
        for img in card.select("img[alt]"):
            platform = canon(img.get("alt"))
            if platform:
                break
        if not platform:
            for l in card.select("a[href]"):
                platform = canon(l.get("href"))
                if platform:
                    break
        if not platform:
            platform = canon(card.get_text(" ", strip=True))
    if not platform:
        platform = canon(a.get("href", ""))
    if not platform:
        slug = a.get("href", "")
        if re.search(r"-self(-|$)", slug):
            platform = "self-hosted"
    if platform not in ALLOWED:
        return None
    return name or a.get("href", ""), platform


def list_programs(pages=40):
    """Only programs on hackerone / sonora / mantis / self-hosted."""
    out = {}
    for p in range(1, pages + 1):
        s = _soup(f"{BASE}/programs?kind=bounty&sort=reward&page={p}")
        if not s:
            break
        fresh = 0
        for a in s.select('a[href*="/programs/"]'):
            slug = a.get("href", "").split("/programs/")[-1].split("#")[0].split("?")[0].strip("/")
            if not slug or "/" in slug or slug in out:
                continue
            hit = _card(a)
            if not hit:
                continue
            name, platform = hit
            out[slug] = {"name": name, "platform": platform}
            fresh += 1
        time.sleep(0.3)
        if fresh == 0 and p > 3:
            break
    for slug, meta in _sitemap_self_hosted().items():
        out.setdefault(slug, meta)
    return out


def _sitemap_self_hosted():
    out = {}
    try:
        r = requests.get(f"{BASE}/sitemap.xml", headers=UA, timeout=25)
        for loc in re.findall(r"<loc>([^<]+)</loc>", r.text):
            hit = re.search(r"/programs/([^/<\s#?]+-self)$", loc)
            if hit:
                s = hit.group(1)
                out[s] = {"name": s.replace("-", " "), "platform": "self-hosted"}
    except Exception:
        pass
    return out


def _is_pill(el):
    return bool(PILL.search(" ".join(el.get("class") or [])))


def page_platform(s):
    for img in s.select("img[alt]"):
        p = canon(img.get("alt"))
        if p:
            return p
    for a in s.select("a[href]"):
        p = canon(a.get("href"))
        if p:
            return p
    head = s.select_one("header, main h1, h1")
    return canon(head.get_text(" ", strip=True) if head else "")


def program_scope(slug):
    s = _soup(f"{BASE}/programs/{slug}")
    if not s:
        return None
    platform = page_platform(s)
    scope, excluded = [], []
    for box in s.select('div[id^="scope-"]'):
        group = GROUPS.get((box.get("id") or "")[6:], "other")
        for li in box.select("li"):
            spans = li.select("span")
            if spans and all(_is_pill(sp) for sp in spans):
                continue
            node = li.select_one("code, span.code") or li
            val = node.get_text(" ", strip=True)
            if not val or len(val) > 200 or DATEY.match(val):
                continue
            scope.append({"asset": val, "group": group})
    for li in s.select('#scope details li, div[id*="exclu"] li'):
        v = li.get_text(" ", strip=True)
        if v and len(v) < 200 and not DATEY.match(v):
            excluded.append(v)
    for e in scope:
        a, low = e["asset"], e["asset"].lower()
        if low.startswith("*."):
            e["kind"] = "wildcard"
        elif CONTRACT.match(a):
            e["kind"] = "contract"
        elif REPO.search(low):
            e["kind"] = "repo"
        elif low.startswith(("wss://", "ws://")):
            e["kind"] = "ws"
        elif low.startswith("http"):
            e["kind"] = "url"
        elif IP.match(a.split(":")[0]):
            e["kind"] = "ip"
        elif HOST.match(a):
            e["kind"] = "host"
        else:
            e["kind"] = "area"
    return {"scope": scope, "excluded": excluded, "platform": platform}


def to_hosts(scope):
    out = set()
    for e in scope:
        if e["kind"] not in ("host", "wildcard", "url", "ws", "ip"):
            continue
        a = e["asset"].strip().lower()
        if a.startswith("*."):
            a = a[2:]
        a = re.sub(r"^[a-z]+://", "", a).split("/")[0].split("?")[0]
        a = a.split("@")[-1].split(":")[0].strip(".")
        if HOST.match(a) or IP.match(a):
            out.add(a)
    return sorted(out)


def discover_urls(host, limit=20, rps_gate=None):
    found, seen = set(), set()
    if rps_gate:
        rps_gate()
    try:
        r = requests.get(f"https://{host}/sitemap.xml", headers=UA, timeout=10)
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
            r = requests.get(url, headers=UA, timeout=10)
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