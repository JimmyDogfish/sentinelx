"""HMAC-protected, append-only Sentinel broker audit log."""

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

ZERO_HASH = "0" * 64
LOCK = threading.Lock()
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def _key() -> bytes:
    value = os.environ.get("SENTINEL_AUDIT_KEY", "")
    if len(value.encode()) < 32:
        raise RuntimeError("SENTINEL_AUDIT_KEY must contain at least 32 bytes")
    return hmac.new(value.encode(), b"sentinel-audit-v1", hashlib.sha256).digest()


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _mac(value: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(value), hashlib.sha256).hexdigest()


def _safe(value, key=""):
    """Remove credential-like values before writing records."""
    if any(word in key.lower() for word in ("token", "password", "secret", "authorization")):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _safe(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return repr(value)


def _write_head(path: Path, seq: int, digest: str, key: bytes) -> None:
    body = {"seq": seq, "hash": digest}
    data = {**body, "hmac": _mac(body, key)}
    target = Path(str(path) + ".head")
    temporary = Path(str(target) + ".tmp")
    temporary.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def record(call, event: dict) -> None:
    """Broker record(call, event) callback. Records every broker outcome."""
    path = Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit.jsonl"))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = _key()

    with LOCK:
        seq = 0
        previous = ZERO_HASH
        if path.exists() and path.stat().st_size:
            with path.open("rb") as stream:
                for line in stream:
                    if line.strip():
                        existing = json.loads(line)
                        seq = existing["seq"] + 1
                        previous = existing["hash"]

        body = {
            "seq": seq,
            "ts": datetime.now(UTC).isoformat(),
            "run_id": call.run_id or "",
            "agent": call.agent or "unverified",
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event.get("reason", ""),
            "args": _safe(call.args),
            "resource": call.resource,
            "action": call.action,
            "executed": bool(event.get("executed", False)),
            "is_error": bool(event.get("is_error", False)),
            "output": _safe(event.get("output", "")),
            "approved": event.get("approved"),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
            "prev_hash": previous,
        }
        digest = _mac(body, key)
        entry = {**body, "hash": digest}

        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

        _write_head(path, seq, digest, key)


def verify(path: Path) -> int:
    key = _key()
    previous = ZERO_HASH
    count = 0

    try:
        with path.open(encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    missing = [field for field in REQUIRED if field not in entry]
                    if missing:
                        raise ValueError(f"missing fields: {', '.join(missing)}")
                    if entry["decision"] not in DECISIONS:
                        raise ValueError(f"invalid decision: {entry['decision']!r}")
                    if entry["seq"] != count:
                        raise ValueError(f"sequence mismatch: expected {count}, got {entry['seq']}")

                    digest = entry.get("hash")
                    body = {k: v for k, v in entry.items() if k != "hash"}
                    if body.get("prev_hash") != previous:
                        raise ValueError("previous hash mismatch")
                    if not isinstance(digest, str) or not hmac.compare_digest(digest, _mac(body, key)):
                        raise ValueError("HMAC mismatch: record modified or forged")

                    previous = digest
                    count += 1
                except (ValueError, KeyError, TypeError, AttributeError) as exc:
                    print(f"VERIFY FAIL: line {line_number}, seq {count}: {exc}", file=sys.stderr)
                    return 1

        if count == 0:
            print("VERIFY FAIL: log is empty", file=sys.stderr)
            return 1

        head_path = Path(str(path) + ".head")
        if not head_path.exists():
            print(f"VERIFY FAIL: missing anchored head file {head_path}", file=sys.stderr)
            return 1

        try:
            head = json.loads(head_path.read_text(encoding="utf-8"))
            head_body = {"seq": head["seq"], "hash": head["hash"]}
            if not hmac.compare_digest(head.get("hmac", ""), _mac(head_body, key)):
                raise ValueError("head HMAC mismatch")
            if head["seq"] != count - 1 or head["hash"] != previous:
                raise ValueError("anchored head mismatch: log truncated, extended, or replaced")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"VERIFY FAIL: anchored head: {exc}", file=sys.stderr)
            return 1

        print(f"VERIFY PASS: {count} records; chain and anchored head intact")
        return 0

    except OSError as exc:
        print(f"VERIFY FAIL: {exc}", file=sys.stderr)
        return 1


def export_json(path: Path) -> int:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    print(json.dumps(records, indent=2, ensure_ascii=False))
    return 0


def show(path: Path) -> int:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for item in records:
        print(
            f"[{item['seq']}] {item['ts']} | {item['agent']} | {item['tool']} | {item['decision']} | {item['reason']}"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel HMAC audit-log tools")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("verify", "export", "show"):
        command = sub.add_parser(name)
        command.add_argument("log", type=Path)
    args = parser.parse_args()

    if args.command == "verify":
        return verify(args.log)
    if args.command == "export":
        return export_json(args.log)
    return show(args.log)


if __name__ == "__main__":
    sys.exit(main())
