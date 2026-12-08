"""Read-only SentinelX security dashboard API."""

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
AUDIT = Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit.jsonl"))
KEY = os.environ.get("SENTINEL_AUDIT_KEY", "")


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify(rows):
    if len(KEY.encode()) < 32:
        return False, "Audit key unavailable"
    key = hmac.new(KEY.encode(), b"sentinel-audit-v1", hashlib.sha256).digest()
    previous = "0" * 64

    for seq, entry in enumerate(rows):
        if entry.get("seq") != seq or entry.get("prev_hash") != previous:
            return False, f"Chain mismatch at record {seq}"
        body = {k: v for k, v in entry.items() if k != "hash"}
        digest = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, str(entry.get("hash", ""))):
            return False, f"HMAC mismatch at record {seq}"
        previous = digest

    if not rows:
        return False, "Audit log is empty"

    try:
        head = json.loads(Path(str(AUDIT) + ".head").read_text())
        body = {"seq": head["seq"], "hash": head["hash"]}
        expected = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
        valid = (
            hmac.compare_digest(expected, head["hmac"]) and head["seq"] == len(rows) - 1 and head["hash"] == previous
        )
        return valid, "Chain and anchored head intact" if valid else "Anchored head mismatch"
    except (OSError, ValueError, KeyError, TypeError):
        return False, "Anchored head missing or invalid"


def snapshot():
    try:
        rows = [json.loads(line) for line in AUDIT.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        rows = []

    decisions = {name: 0 for name in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")}
    agents, tools = {}, {}
    executed = blocked = flagged = 0

    for row in rows:
        decision = row.get("decision", "UNKNOWN")
        decisions[decision] = decisions.get(decision, 0) + 1
        agent = row.get("agent", "unknown")
        tool = row.get("tool", "unknown")
        agents[agent] = agents.get(agent, 0) + 1
        tools[tool] = tools.get(tool, 0) + 1
        executed += bool(row.get("executed"))
        blocked += decision == "BLOCK"
        flagged += bool(row.get("flag"))

    valid, message = verify(rows)
    recent = []
    for row in reversed(rows[-100:]):
        recent.append(
            {
                "seq": row.get("seq"),
                "ts": row.get("ts"),
                "agent": row.get("agent"),
                "tool": row.get("tool"),
                "resource": row.get("resource"),
                "decision": row.get("decision"),
                "reason": row.get("reason"),
                "executed": row.get("executed"),
                "flag": row.get("flag"),
                "is_error": row.get("is_error"),
            }
        )

    return {
        "total": len(rows),
        "decisions": decisions,
        "agents": agents,
        "tools": tools,
        "executed": executed,
        "blocked": blocked,
        "flagged": flagged,
        "integrity": {"valid": valid, "message": message},
        "events": recent,
        "updated": rows[-1].get("ts") if rows else None,
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            self.send_json({"status": "online"})
        elif path == "/api/overview":
            self.send_json(snapshot())
        elif path == "/" or path == "/index.html":
            self.send_file(ROOT / "index.html", "text/html; charset=utf-8")
        else:
            self.send_error(404)

    def send_json(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, content_type):
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("[dashboard] " + fmt % args)


if __name__ == "__main__":
    print("SentinelX dashboard: http://127.0.0.1:8765")
    print(f"Audit source: {AUDIT.resolve()}")
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
