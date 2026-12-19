"""Admin-only, explicit Gmail review. No agent tools, LLM or message bodies in the registry."""
import json
import re
import secrets
import sqlite3
import time
from contextlib import closing

LABEL = "AgentShield - Quarantaine"
STORE = "/var/lib/agentshield/google/mail-review.db"


class Stale(Exception):
    pass


def detect(hooks, message, correlation):
    from .hooks import HookContext
    gate = hooks.check_tool_content("read_email", json.dumps(message, ensure_ascii=False),
                                    HookContext(correlation, "Analyser les messages Gmail"))
    verdicts = [e.verdict for e in gate.events if e.verdict]
    if gate.reason_code == "ENGINE_FAIL_CLOSED" or not verdicts or any(v.get("degraded") for v in verdicts):
        raise Stale()
    if gate.decision == "ALLOW":
        return None
    if any(v.get("attackType") == "phishing" for v in verdicts):
        return "phishing"
    if any(v.get("attackType") == "indirect_injection" for v in verdicts):
        return "injection"
    if gate.decision == "SANITIZE":
        return "review"
    raise Stale()


def current(gmail, ident):
    if not re.fullmatch("[a-zA-Z0-9_-]{1,64}", ident):
        raise Stale()
    data = gmail.api.get_json("messages/" + ident, params={"format": "minimal", "fields": "id,labelIds,historyId"})
    if data.get("id") != ident or not data.get("historyId") or not isinstance(data.get("labelIds"), list):
        raise Stale()
    return set(data["labelIds"]), str(data["historyId"])


def matches(labels, source, marker):
    if labels & {"TRASH", "DRAFT", "SENT"}:
        return False
    if source == "inbox":
        return "INBOX" in labels and "SPAM" not in labels and marker not in labels
    return marker in labels and "INBOX" not in labels and ("SPAM" in labels) == (source == "spam")


def review(gmail, actor, op, ticket="", classifier=None, path=STORE):
    account = gmail.api.get_json("profile").get("emailAddress", "").strip().lower()
    if not account or "@" not in account:
        raise Stale()
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE IF NOT EXISTS held(account TEXT, mid TEXT, source TEXT, marker TEXT,
          kind TEXT, received TEXT, PRIMARY KEY(account,mid));
        CREATE TABLE IF NOT EXISTS tickets(token TEXT PRIMARY KEY, actor TEXT, account TEXT,
          mid TEXT, op TEXT, source TEXT, marker TEXT, version TEXT, kind TEXT, received TEXT, expires INTEGER);
        """)
        with db:
            db.execute("DELETE FROM tickets WHERE expires <= ?", (time.time(),))
        if op in ("scan", "list"):
            rows = []
            skipped = 0
            pending = []
            def add(mid, source, marker, kind, received, version):
                actions = ["restore"] if source != "inbox" else (["hold", "spam"] if kind == "phishing" else ["hold"])
                keys = {a: secrets.token_hex(24) for a in actions}
                for a, key in keys.items():
                    pending.append((key, actor, account, mid, a, source, marker, version, kind, received))
                rows.append(dict(kind=kind, source=source, received=received, actions=keys, ref=mid[-8:]))
            tracked = set()
            for r in db.execute("SELECT * FROM held WHERE account=? ORDER BY rowid DESC", (account,)).fetchall():
                mid = r["mid"]
                try:
                    labels, version = current(gmail, mid)
                    if matches(labels, r["source"], r["marker"]):
                        tracked.add(mid)
                        add(mid, r["source"], r["marker"], r["kind"], r["received"], version)
                    else:
                        skipped += 1
                except Exception:
                    skipped += 1
            count = 0
            if op == "scan":
                ids = gmail.list_ids("", 10)
                for mid in ids:
                    count += 1
                    try:
                        if mid in tracked:
                            continue
                        msg = gmail.get_message(mid)
                        if msg.get("id") != mid:
                            raise Stale()
                        kind = classifier(msg)
                        if not kind:
                            continue
                        labels, version = current(gmail, mid)
                        if not matches(labels, "inbox", ""):
                            raise Stale()
                        add(mid, "inbox", "", kind, msg.get("receivedAt") or "", version)
                    except Exception:
                        skipped += 1
            with db:
                db.execute("DELETE FROM tickets WHERE actor=? AND account=?", (actor, account))
                db.executemany("INSERT INTO tickets VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               [(*p, int(time.time())+600) for p in pending])
            return dict(items=rows, skipped=skipped, scanned=count)
        if op not in {"hold", "spam", "restore"}:
            raise Stale()
        db.execute("BEGIN IMMEDIATE")
        r = db.execute("SELECT * FROM tickets WHERE token=? AND actor=? AND account=? AND op=? AND expires>?",
                       (ticket, actor, account, op, time.time())).fetchone()
        if not r:
            raise Stale()
        mid = r["mid"]
        db.execute("DELETE FROM tickets WHERE account=? AND mid=?", (account, mid))
        db.commit()
        labels, version = current(gmail, mid)
        if version != r["version"] or not matches(labels, r["source"], r["marker"]):
            raise Stale()
        if op == "restore":
            marker = r["marker"]
            if not db.execute("SELECT 1 FROM held WHERE account=? AND mid=? AND source=? AND marker=?",
                              (account, mid, r["source"], marker)).fetchone():
                raise Stale()
            add_labels, remove = ["INBOX"], [marker]
        else:
            marker = "SPAM" if op == "spam" else gmail._label_id(LABEL)
            if op == "hold" and (not marker.startswith("Label_") or marker in labels):
                raise Stale()
            add_labels, remove = [marker], ["INBOX"]
            # Keep recovery information even if Gmail applies a change but the response times out.
            with db:
                db.execute("INSERT OR REPLACE INTO held VALUES(?,?,?,?,?,?)",
                           (account, mid, op, marker, r["kind"], r["received"]))
        if current(gmail, mid) != (labels, version):
            raise Stale()
        gmail.api.request("POST", "messages/" + mid + "/modify",
                          json_body={"addLabelIds": add_labels, "removeLabelIds": remove}, max_bytes=2000000)
        after, _ = current(gmail, mid)
        if not matches(after, "inbox" if op == "restore" else op, marker):
            raise Stale()
        if op == "restore":
            with db:
                db.execute("DELETE FROM held WHERE account=? AND mid=?", (account, mid))
        return dict(done=op, ref=mid[-8:])
