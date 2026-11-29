"""Sync the case between laptops through the private git repo.

What is shared: only encrypted case data, as small files under `sync/` in the repo. The encryption key is never
shared this way (each laptop holds the same key in its own Keychain). The knowledge base and the activity log stay
local to each laptop.

Design: git never has to merge anything.
  * Documents, their encrypted files and AI reviews are immutable records named by a random id. A new record is a
    new file; a deleted record is a deleted file.
  * Case answers and names live in one encrypted state file *per laptop* (`sync/state/<machine>.json`). Each laptop
    only ever writes its own file. When it reads another laptop's file it merges field by field against the last
    state both sides agreed on, so two people editing different fields both keep their changes. If both changed the
    same field, the laptop that syncs second keeps its own value (the other is in git history).
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from . import audit, cases, documents, identity, review, vault
from .checks import DOC_TYPES
from .config import settings
from .db import connect
from .engine import CaseFacts

SYNC_DIR = "sync"
INTERVAL = 120          # seconds between background checks for partner changes
DEBOUNCE = 3            # seconds to wait after a local change before syncing
_ID = re.compile(r"[0-9a-f]{32}")
_REVIEW_KEY = re.compile(r"[0-9a-f]{32}\.[0-9a-f]{16}")
_MACHINE = re.compile(r"[0-9a-f]{12}")
ROLES = {"none", "petitioner", "beneficiary"}
_lock = threading.Lock()


class SyncError(Exception):
    pass


# ---------- small helpers ----------

def _root() -> Path:
    return settings.repo_dir


def _sdir() -> Path:
    return _root() / SYNC_DIR


def _state_path() -> Path:
    return settings.data_dir / "sync_state.json"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _b64(b: bytes | None) -> str | None:
    return None if b is None else base64.b64encode(b).decode()


def _unb64(s: str | None) -> bytes | None:
    return None if s is None else base64.b64decode(s.encode(), validate=True)


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def _git(*args: str, check: bool = True, timeout: int = 90) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        r = subprocess.run(["git", *args], cwd=_root(), capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired as e:
        raise SyncError("git timed out (no network?)") from e
    if check and r.returncode != 0:
        raise SyncError((r.stderr or r.stdout).strip()[:300] or "git failed")
    return r.stdout


def enabled() -> bool:
    if not settings.sync_enabled or not (_root() / ".git").exists():
        return False
    try:
        return bool(_git("remote", "get-url", "origin", check=False, timeout=10).strip())
    except SyncError:
        return False


# ---------- local state (never committed) ----------

def _load_state() -> dict:
    try:
        s = json.loads(_state_path().read_text())
    except (OSError, ValueError):
        s = {}
    if not _MACHINE.fullmatch(str(s.get("machine", ""))):
        s["machine"] = uuid.uuid4().hex[:12]
    s.setdefault("synced", [])
    return s


def _save_state(s: dict) -> None:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    tmp = _state_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(s))
    tmp.replace(_state_path())


def status() -> dict:
    s = _load_state()
    return {"enabled": enabled(), "last_sync": s.get("last_sync"), "error": s.get("error"), "running": _lock.locked()}


def label() -> str:
    st = status()
    if not st["enabled"]:
        return ""
    if st["error"]:
        return "Not synced"
    if not st["last_sync"]:
        return "Not synced yet"
    secs = (datetime.now(UTC) - datetime.fromisoformat(st["last_sync"])).total_seconds()
    if secs < 90:
        return "Synced just now"
    if secs < 3600:
        return f"Synced {int(secs // 60)} min ago"
    return f"Synced {int(secs // 3600)} h ago"


# ---------- records ----------

def _local_records() -> tuple[dict[str, dict], dict[str, dict]]:
    """(documents by vault_id, reviews by review key), as JSON-able dicts of still-encrypted values."""
    docs: dict[str, dict] = {}
    revs: dict[str, dict] = {}
    with connect() as conn:
        for r in conn.execute("SELECT * FROM document"):
            docs[r["vault_id"]] = {
                "doc_type": r["doc_type"], "role": r["role"], "display_name": r["display_name"], "kind": r["kind"],
                "size": r["size"], "sha256": r["sha256"], "uploaded_at": r["uploaded_at"],
                "extract_enc": _b64(r["extract_enc"]),
            }
        for r in conn.execute("SELECT l.*, d.vault_id FROM llm_review l JOIN document d ON d.id = l.doc_id"):
            tag = hashlib.sha256(f"{r['payload_sha256']}|{r['created_at']}".encode()).hexdigest()[:16]
            revs[f"{r['vault_id']}.{tag}"] = {
                "vault_id": r["vault_id"], "model": r["model"], "payload_sha256": r["payload_sha256"],
                "result_enc": _b64(r["result_enc"]), "created_at": r["created_at"],
            }
    return docs, revs


def _remote_keys(sub: str, pattern: re.Pattern) -> set[str]:
    d = _sdir() / sub
    if not d.is_dir():
        return set()
    out = set()
    for f in d.iterdir():
        name = f.name[:-5] if sub != "vault" and f.name.endswith(".json") else f.name
        if f.is_file() and not f.is_symlink() and pattern.fullmatch(name):
            out.add(name)
    return out


def _read_json(path: Path) -> dict | None:
    try:
        v = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return v if isinstance(v, dict) else None


def _write_if_changed(path: Path, text: str) -> None:
    if path.exists() and path.read_text() == text:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _import_document(vid: str) -> bool:
    rec = _read_json(_sdir() / "documents" / f"{vid}.json")
    blob = _sdir() / "vault" / vid
    if not rec or not blob.is_file() or blob.is_symlink():
        return False
    try:
        if rec["doc_type"] not in DOC_TYPES or rec["role"] not in ROLES or rec["kind"] not in ("pdf", "image"):
            return False
        size = int(rec["size"])
        extract = _unb64(rec.get("extract_enc"))
        settings.vault_dir.mkdir(parents=True, exist_ok=True)
        (settings.vault_dir / vid).write_bytes(blob.read_bytes())
        with connect() as conn:
            conn.execute(
                "INSERT INTO document (doc_type, role, display_name, kind, size, sha256, vault_id, extract_enc, uploaded_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (rec["doc_type"], rec["role"], str(rec["display_name"]), rec["kind"], size, str(rec["sha256"]), vid,
                 extract, str(rec["uploaded_at"])))
        return True
    except (KeyError, ValueError, TypeError):
        return False


def _import_review(key: str) -> bool:
    rec = _read_json(_sdir() / "reviews" / f"{key}.json")
    if not rec:
        return False
    try:
        with connect() as conn:
            d = conn.execute("SELECT id FROM document WHERE vault_id = ?", (str(rec["vault_id"]),)).fetchone()
            if not d:
                return False
            conn.execute(
                "INSERT INTO llm_review (doc_id, model, payload_sha256, result_enc, created_at) VALUES (?,?,?,?,?)",
                (d["id"], str(rec["model"]), str(rec["payload_sha256"]), _unb64(rec["result_enc"]), str(rec["created_at"])))
        return True
    except (KeyError, ValueError, TypeError):
        return False


def _delete_local_document(vid: str) -> None:
    with connect() as conn:
        r = conn.execute("SELECT id FROM document WHERE vault_id = ?", (vid,)).fetchone()
    if r:
        review.purge(r["id"])
        documents.delete(r["id"])


# ---------- case answers and names: per-laptop state files, merged field by field ----------

def _flat(d: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(_flat(v, f"{prefix}{k}."))
        else:
            out[prefix + k] = v
    return out


def _unflat(flat: dict) -> dict:
    out: dict = {}
    for k, v in flat.items():
        cur = out
        *parents, leaf = k.split(".")
        for p in parents:
            cur = cur.setdefault(p, {})
        cur[leaf] = v
    return out


def _merge3(base: dict, mine: dict, theirs: dict) -> tuple[dict, list[str]]:
    out, conflicts = {}, []
    for k in sorted(base.keys() | mine.keys() | theirs.keys()):
        b, m, t = base.get(k), mine.get(k), theirs.get(k)
        if m == t:
            out[k] = m
        elif m == b:
            out[k] = t
        elif t == b:
            out[k] = m
        else:
            out[k] = m          # same field changed on both laptops: the later syncer (this one) keeps its value
            conflicts.append(k)
    return out, conflicts


def _enc(obj: dict) -> str:
    return vault.vault_cipher().encrypt(json.dumps(obj, sort_keys=True).encode()).decode()


def _dec(token: str) -> dict:
    return json.loads(vault.vault_cipher().decrypt(token.encode()))


def _merge_states(state: dict, machine: str) -> list[str]:
    """Fold every other laptop's published answers/names into this one. Returns conflicting field names."""
    facts = _flat(cases.get_facts().model_dump(mode="json"))
    ident = _flat(identity.get().model_dump(mode="json"))
    base_f = _flat(_dec(state["base_facts"])) if state.get("base_facts") else _flat(CaseFacts().model_dump(mode="json"))
    base_i = _flat(_dec(state["base_identity"])) if state.get("base_identity") else _flat(identity.Identity().model_dump(mode="json"))
    conflicts: list[str] = []
    sd = _sdir() / "state"
    others = sorted(f for f in sd.glob("*.json") if _MACHINE.fullmatch(f.stem) and f.stem != machine) if sd.is_dir() else []
    new_f, new_i = facts, ident
    for f in others:
        rec = _read_json(f)
        if not rec:
            continue
        try:
            tf, ti = _flat(_dec(rec["facts_enc"])), _flat(_dec(rec["identity_enc"]))
        except Exception as e:  # wrong key or damaged file: say so, change nothing
            raise SyncError("A shared file could not be opened with this laptop's encryption key.") from e
        new_f, c1 = _merge3(base_f, new_f, tf)
        new_i, c2 = _merge3(base_i, new_i, ti)
        conflicts += c1 + c2
    if new_f != facts:
        cases.save_facts(CaseFacts.model_validate(_unflat(new_f)))
    if new_i != ident:
        identity.save(identity.Identity.model_validate(_unflat(new_i)))
    return conflicts


# ---------- the sync itself ----------

def _publish(state: dict, machine: str) -> None:
    f = cases.get_facts().model_dump(mode="json")
    i = identity.get().model_dump(mode="json")
    state["base_facts"], state["base_identity"] = _enc(f), _enc(i)
    _write_if_changed(_sdir() / "state" / f"{machine}.json", _dump({
        "facts_enc": state["base_facts"], "identity_enc": state["base_identity"], "published_at": _now()}))


def _run() -> dict:
    state = _load_state()
    machine = state["machine"]
    summary = {"added": 0, "removed": 0, "conflicts": []}
    pull_error = None
    try:
        _git("pull", "--rebase", "--autostash")
    except SyncError as e:
        _git("rebase", "--abort", check=False, timeout=30)
        pull_error = str(e)

    docs, revs = _local_records()
    synced = set(state["synced"])
    if pull_error is None:
        remote_docs = _remote_keys("documents", _ID)
        remote_revs = _remote_keys("reviews", _REVIEW_KEY)
        # removed on the other laptop: we still have it, it is gone from the repo, and it was in sync before
        for vid in sorted(k for k in docs if f"documents/{k}" in synced and k not in remote_docs):
            _delete_local_document(vid)
            summary["removed"] += 1
        for vid in sorted(remote_docs - set(docs) - {k.split("/", 1)[1] for k in synced if k.startswith("documents/")}):
            summary["added"] += _import_document(vid)
        docs, revs = _local_records()
        for key in sorted(remote_revs - set(revs) - {k.split("/", 1)[1] for k in synced if k.startswith("reviews/")}):
            _import_review(key)
        docs, revs = _local_records()
        summary["conflicts"] = _merge_states(state, machine)

    # publish this laptop's state: records that exist here, minus ones deleted here
    for vid, rec in docs.items():
        _write_if_changed(_sdir() / "documents" / f"{vid}.json", _dump(rec))
        src = settings.vault_dir / vid
        dst = _sdir() / "vault" / vid
        if src.is_file() and not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
    for key, rec in revs.items():
        _write_if_changed(_sdir() / "reviews" / f"{key}.json", _dump(rec))
    for sub, keep, pat, suffix in (("documents", set(docs), _ID, ".json"), ("reviews", set(revs), _REVIEW_KEY, ".json"),
                                    ("vault", set(docs), _ID, "")):
        d = _sdir() / sub
        for name in _remote_keys(sub, pat) - keep:
            (d / f"{name}{suffix}").unlink(missing_ok=True)
    _publish(state, machine)

    _git("add", "-A", SYNC_DIR)
    if _git("status", "--porcelain", "--", SYNC_DIR).strip():
        _git("commit", "-m", "sync: case data", "--", SYNC_DIR)
    pushed_error = None
    for attempt in range(3):
        try:
            _git("push", timeout=120)
            pushed_error = None
            break
        except SyncError as e:
            pushed_error = str(e)
            if attempt < 2:
                try:
                    _git("pull", "--rebase", "--autostash")
                except SyncError:
                    _git("rebase", "--abort", check=False, timeout=30)
                    break

    state["synced"] = sorted([f"documents/{k}" for k in docs] + [f"reviews/{k}" for k in revs])
    err = pull_error or pushed_error
    state["error"] = ("Could not reach GitHub. Changes are saved here and will sync when it is back." if err else None)
    if not err:
        state["last_sync"] = _now()
    _save_state(state)
    if summary["added"] or summary["removed"] or summary["conflicts"]:
        audit.log("sync_applied", f"added={summary['added']} removed={summary['removed']} "
                                  f"conflicts={','.join(summary['conflicts']) or 'none'}")
    if err:
        audit.log("sync_failed", "pull" if pull_error else "push")
    return summary


def sync_now() -> dict:
    """Run one sync. Safe to call from anywhere; one runs at a time, failures are recorded, never raised."""
    if not enabled():
        return status()
    with _lock:
        try:
            _run()
        except Exception as e:  # noqa: BLE001 - keep the app up; show a short reason in the sidebar
            s = _load_state()
            s["error"] = f"Sync problem: {str(e)[:160]}"
            _save_state(s)
            audit.log("sync_failed", type(e).__name__)
    return status()


# ---------- background worker ----------

_wake = threading.Event()
_stop = threading.Event()
_thread: threading.Thread | None = None


def kick() -> None:
    """Ask for a sync soon (called after the user changes something)."""
    _wake.set()


def _loop() -> None:
    sync_now()
    while not _stop.is_set():
        kicked = _wake.wait(timeout=INTERVAL)
        if _stop.is_set():
            break
        if kicked:
            _stop.wait(DEBOUNCE)
            _wake.clear()
        sync_now()


def start() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _wake.clear()
    _thread = threading.Thread(target=_loop, name="k1-sync", daemon=True)
    _thread.start()


def stop() -> None:
    """Stop the worker and make one last attempt so the last change is not left behind."""
    _stop.set()
    _wake.set()
    if _thread:
        _thread.join(timeout=5)
    if enabled():
        sync_now()
