#!/usr/bin/env python3
"""XSS-only autonomous bug bounty sweeper over bugbounty.fyi programs."""
import csv, io, json, queue, random, sqlite3, string, threading, time
from datetime import datetime
from urllib.parse import urlsplit, parse_qs

import requests
from flask import Flask, Response, jsonify, request

import scraper, xss
from ui import PAGE

requests.packages.urllib3.disable_warnings()
app = Flask(__name__)
DB = "sweep.db"
lock = threading.Lock()
LOGQ = queue.Queue(maxsize=4000)
STATE = {"running": False, "stop": False, "host": "", "url": "", "done": 0, "total": 0}
FETCHING = {"v": False}
CALLBACK = "http://127.0.0.1:8420"
BLIND_TOKEN = "".join(random.choices(string.ascii_lowercase, k=10))
RPS = {"min_gap": 1 / 8, "last": 0.0}
UA = {"User-Agent": "Mozilla/5.0 (compatible; xsslab)"}

def gate():
    with lock:
        d = time.time() - RPS["last"]
        if d < RPS["min_gap"]:
            time.sleep(RPS["min_gap"] - d)
        RPS["last"] = time.time()

def db():
    c = sqlite3.connect(DB, check_same_thread=False)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS programs(slug TEXT PRIMARY KEY, name TEXT, max_reward TEXT,
      scope TEXT, excluded TEXT, hosts TEXT, enabled INT DEFAULT 0, fetched REAL);
    CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, ts REAL, program TEXT,
      host TEXT, url TEXT, param TEXT, ctx TEXT, payload TEXT, evidence TEXT,
      proof TEXT, csp TEXT, waf TEXT, fp TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, ts REAL, level TEXT, msg TEXT);
    """)
    return c

def log(msg, level="info"):
    line = f"{datetime.now().strftime('%H:%M:%S')} {msg}"
    try:
        LOGQ.put_nowait({"level": level, "msg": line})
    except queue.Full:
        pass
    c = db()
    c.execute("INSERT INTO logs(ts,level,msg) VALUES(?,?,?)", (time.time(), level, msg))
    c.commit()
    c.close()
    print(line, flush=True)

def save(f):
    c = db()
    c.execute("""INSERT OR IGNORE INTO findings(ts,program,host,url,param,ctx,payload,
                 evidence,proof,csp,waf,fp) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
              (time.time(), f["program"], f["host"], f["url"], f["param"], f["ctx"],
               f["payload"], f["evidence"], f["proof"], f["csp"], f["waf"], f["fp"]))
    c.commit()
    c.close()

def test_url(program, url, waf_names):
    host = urlsplit(url).netloc
    gate()
    try:
        r = requests.get(url, timeout=12, verify=False, headers=UA)
    except Exception:
        return
    if "html" not in r.headers.get("content-type", ""):
        return
    csp = xss.csp_report(r.headers)
    if not csp["inline"]:
        log(f"  csp strict on {host}, testing src/href contexts only", "warn")

    params = list(parse_qs(urlsplit(url).query))
    if not params:
        return

    for param in params[:6]:
        mark = f"{xss.MARK}{xss.token()}"
        probe = xss.inject(url, param, mark)
        gate()
        try:
            pr = requests.get(probe, timeout=12, verify=False, headers=UA)
        except Exception:
            continue
        if mark not in pr.text:
            continue

        ctx, window = xss.detect_context(pr.text, mark)
        log(f"  reflected {param} @ {host} ctx={ctx}", "good")

        for enc in xss.ENCODINGS:
            for payload in xss.build(ctx, enc, js=ctx.startswith("js")):
                for variant in xss.evade(payload, waf_names):
                    target = xss.inject(url, param, variant)
                    gate()
                    try:
                        vr = requests.get(target, timeout=12, verify=False, headers=UA)
                    except Exception:
                        continue
                    executed = False
                    if xss.HEADLESS:
                        executed, _, _ = xss.prove(target)
                    reflected = any(k in vr.text for k in ("onerror", "onload", "alert"))
                    if not (executed or reflected):
                        continue
                    save({"program": program, "host": host, "url": url, "param": param,
                          "ctx": ctx, "payload": variant, "evidence": window,
                          "proof": "executed" if executed else "reflected",
                          "csp": json.dumps(csp), "waf": ",".join(waf_names),
                          "fp": xss.token(12)})
                    log(f"  HIT {host} {param} [{ctx}] {'EXEC' if executed else 'refl'}", "hit")
                    return

def dom_pass(program, urls):
    import re as _re
    for url in urls:
        gate()
        try:
            r = requests.get(url, timeout=12, verify=False, headers=UA)
        except Exception:
            continue
        js = "\n".join(_re.findall(r"<script[^>]*>(.*?)</script>", r.text, 16))
        if not js.strip():
            continue
        hits = xss.dom_candidates(js)
        for h in hits[:4]:
            log(f"  dom sink {h['sink']} <- {','.join(h['sources'])} @ {url}", "warn")
            for cand in xss.hash_urls(url):
                gate()
                executed = False
                if xss.HEADLESS:
                    executed, _, _ = xss.prove(cand)
                if executed:
                    save({"program": program, "host": urlsplit(url).netloc, "url": url,
                          "param": "hash", "ctx": "dom", "payload": cand.split("#")[-1],
                          "evidence": h["snippet"], "proof": "executed", "csp": "{}",
                          "waf": "", "fp": xss.token(12)})
                    log(f"  DOM HIT {url}", "hit")
                    break

def worker(programs):
    STATE.update(running=True, stop=False, done=0, total=len(programs))
    c = db()
    for idx, slug in enumerate(programs):
        if STATE["stop"]:
            break
        row = c.execute("SELECT name,hosts FROM programs WHERE slug=?", (slug,)).fetchone()
        if not row:
            continue
        name, hosts = row
        host_list = json.loads(hosts or "[]")
        if not host_list:
            log(f"[{idx+1}/{len(programs)}] {name} — no web scope, skipped", "warn")
            STATE["done"] = idx + 1
            continue

        log(f"[{idx+1}/{len(programs)}] {name} — {len(host_list)} hosts", "run")
        all_urls = []
        for host in host_list[:12]:
            if STATE["stop"]:
                break
            STATE["host"] = host
            urls = scraper.discover_urls(host, limit=25, rps_gate=gate)
            log(f"  {host}: {len(urls)} urls")
            all_urls.extend(urls)

        waf_names = []
        if all_urls:
            try:
                hr = requests.get(all_urls[0], timeout=12, verify=False, headers=UA)
                waf_names = xss.waf(hr.headers, hr.text[:2000])
                if waf_names:
                    log(f"  waf: {','.join(waf_names)}", "warn")
            except Exception:
                pass

        for u in all_urls:
            if STATE["stop"]:
                break
            STATE["url"] = u
            test_url(slug, u, waf_names)

        dom_pass(slug, all_urls[:20])
        STATE["done"] = idx + 1
        time.sleep(0.5)

    log("run complete" if not STATE["stop"] else "stopped", "run")
    STATE["running"] = False

@app.get("/")
def home():
    return PAGE

@app.post("/api/fetch")
def api_fetch():
    if FETCHING["v"]:
        return {"ok": False, "msg": "fetch already running"}
    FETCHING["v"] = True

    def job():
        try:
            log("fetching program list from bugbounty.fyi")
            progs = scraper.list_programs()
            log(f"{len(progs)} programs found")
            c = db()
            for slug, name in progs.items():
                c.execute("INSERT OR IGNORE INTO programs(slug,name) VALUES(?,?)", (slug, name))
            c.commit()
            todo = [r[0] for r in c.execute(
                "SELECT slug FROM programs WHERE fetched IS NULL LIMIT 400")]
            log(f"{len(todo)} programs need scope")
            for i, slug in enumerate(todo, 1):
                sc = scraper.program_scope(slug)
                if not sc:
                    c.execute("UPDATE programs SET fetched=? WHERE slug=?", (time.time(), slug))
                    c.commit()
                    continue
                hosts = scraper.to_hosts(sc["scope"])
                c.execute("UPDATE programs SET scope=?,excluded=?,hosts=?,fetched=? WHERE slug=?",
                          (json.dumps(sc["scope"]), json.dumps(sc["excluded"]),
                           json.dumps(hosts), time.time(), slug))
                c.commit()
                tag = f"{len(hosts)} hosts" if hosts else "no web scope"
                log(f"  [{i}/{len(todo)}] {slug}: {tag}", "good" if hosts else "warn")
                time.sleep(0.35)
            n = c.execute("SELECT COUNT(*) FROM programs WHERE enabled=1").fetchone()[0]
            if n == 0:
                rows = c.execute("SELECT slug,hosts FROM programs WHERE fetched=1").fetchall()
                picked = [s for s, h in rows if json.loads(h or "[]")][:10]
                for s in picked:
                    c.execute("UPDATE programs SET enabled=1 WHERE slug=?", (s,))
                c.commit()
                log(f"auto-enabled {len(picked)} programs with web scope", "good")
            c.close()
            log("scope fetch complete", "good")
        finally:
            FETCHING["v"] = False

    threading.Thread(target=job, daemon=True).start()
    return {"ok": True}

@app.get("/api/programs")
def api_programs():
    c = db()
    rows = c.execute("SELECT slug,name,max_reward,scope,hosts,enabled,fetched "
                     "FROM programs ORDER BY enabled DESC, name").fetchall()
    out = []
    for slug, name, rew, scope, hosts, en, fetched in rows:
        out.append({"slug": slug, "name": name, "reward": rew, "enabled": bool(en),
                    "hosts": json.loads(hosts or "[]"),
                    "scope": json.loads(scope or "[]"), "fetched": bool(fetched)})
    c.close()
    return jsonify(out)

@app.post("/api/toggle")
def api_toggle():
    d = request.json
    c = db()
    c.execute("UPDATE programs SET enabled=? WHERE slug=?", (1 if d["on"] else 0, d["slug"]))
    c.commit()
    c.close()
    return {"ok": True}

@app.post("/api/start")
def api_start():
    if STATE["running"]:
        return {"ok": False, "msg": "already running"}
    c = db()
    slugs = [r[0] for r in c.execute("SELECT slug FROM programs WHERE enabled=1 AND fetched=1")]
    c.close()
    if not slugs:
        return {"ok": False, "msg": "enable at least one fetched program"}
    threading.Thread(target=worker, args=(slugs,), daemon=True).start()
    return {"ok": True, "count": len(slugs)}

@app.post("/api/stop")
def api_stop():
    STATE["stop"] = True
    return {"ok": True}

@app.get("/api/state")
def api_state():
    return jsonify(STATE)

@app.get("/api/findings")
def api_findings():
    c = db()
    rows = c.execute("SELECT id,program,host,url,param,ctx,payload,evidence,proof,csp,waf,ts "
                     "FROM findings ORDER BY ts DESC LIMIT 500").fetchall()
    c.close()
    keys = ["id", "program", "host", "url", "param", "ctx", "payload",
            "evidence", "proof", "csp", "waf", "ts"]
    return jsonify([dict(zip(keys, r)) for r in rows])

@app.get("/api/logs")
def api_logs():
    def gen():
        c = db()
        for level, msg in c.execute("SELECT level,msg FROM logs ORDER BY id DESC LIMIT 120"):
            yield f"data: {json.dumps({'level': level, 'msg': msg})}\n\n"
        c.close()
        while True:
            try:
                item = LOGQ.get(timeout=15)
                yield f"data: {json.dumps(item)}\n\n"
            except queue.Empty:
                yield ": ping\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.get("/api/export/<fmt>")
def api_export(fmt):
    c = db()
    rows = c.execute("SELECT program,host,url,param,ctx,payload,proof,csp,waf,ts "
                     "FROM findings").fetchall()
    c.close()
    keys = ["program", "host", "url", "param", "ctx", "payload", "proof", "csp", "waf", "ts"]
    if fmt == "json":
        return jsonify([dict(zip(keys, r)) for r in rows])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(keys)
    w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; findings.csv"})

@app.get("/cb/<tok>")
def cb(tok):
    log(f"BLIND HIT {request.remote_addr} {request.headers.get('User-Agent','')[:80]}", "hit")
    return Response("", mimetype="text/javascript")

@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    return resp

@app.post("/api/reset")
def api_reset():
    c = db()
    for t in ("findings", "logs", "programs"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    c.close()
    return {"ok": True}

if __name__ == "__main__":
    db()
    log(f"ready — blind callback {CALLBACK}/cb/{BLIND_TOKEN}")
    app.run("127.0.0.1", 8420, threaded=True, debug=False)