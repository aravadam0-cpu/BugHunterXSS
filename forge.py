"""Solidity / Foundry helpers: clone, static scan, forge build & test."""
import os, re, shutil, subprocess, tempfile

HAS_GIT = shutil.which("git") is not None
HAS_FORGE = shutil.which("forge") is not None
BASE = os.path.join(tempfile.gettempdir(), "bh_forge")

PATTERNS = [
    (r"\.call\{value:[^}]*\}\(", "low-level call with value", "med"),
    (r"delegatecall\(", "delegatecall", "high"),
    (r"tx\.origin", "tx.origin auth", "med"),
    (r"selfdestruct\(", "selfdestruct", "low"),
    (r"block\.timestamp", "timestamp dependency", "low"),
    (r"assembly\s*\{", "inline assembly", "low"),
    (r"function\s+\w+\s*\([^)]*\)\s*(public|external)[^{]*\{[^}]*=\s*\w+\s*;",
     "state write without guard", "med"),
    (r"\.transfer\(" , "transfer (2300 gas)", "low"),
    (r"unchecked\s*\{", "unchecked block", "low"),
    (r"pragma solidity\s+\^?0\.[0-7]\.", "old solidity version", "med"),
]


def clone(url, slug):
    os.makedirs(BASE, exist_ok=True)
    dest = os.path.join(BASE, re.sub(r"[^a-z0-9_.-]", "_", slug))
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    try:
        subprocess.run(["git", "clone", "--depth", "1", "--recurse-submodules",
                        "--shallow-submodules", url, dest],
                       capture_output=True, timeout=300)
    except Exception:
        return None
    return dest if os.path.isdir(dest) else None


def cleanup(path):
    shutil.rmtree(path, ignore_errors=True)


def scan(path):
    out = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in ("lib", "node_modules", ".git", "out", "cache")]
        for fn in files:
            if not fn.endswith(".sol"):
                continue
            fp = os.path.join(root, fn)
            try:
                lines = open(fp, encoding="utf-8", errors="ignore").read().splitlines()
            except Exception:
                continue
            for i, line in enumerate(lines, 1):
                if line.strip().startswith("//"):
                    continue
                for pat, label, sev in PATTERNS:
                    if re.search(pat, line):
                        out.append({"file": os.path.relpath(fp, path), "line": i,
                                    "pattern": label, "severity": sev,
                                    "snippet": line.strip()[:160]})
    return out


def _run(args, cwd):
    try:
        p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=600)
        return p.returncode == 0, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return False, str(e)


def build(path):
    return _run(["forge", "build"], path)


def test(path):
    return _run(["forge", "test", "-vv"], path)