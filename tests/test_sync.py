"""Two laptops, one bare 'GitHub' remote, one shared encryption key."""
import io
import subprocess

import pytest
from PIL import Image

from k1_tracker import cases, documents, engine, identity, sync
from k1_tracker.config import settings
from k1_tracker.db import connect, init_db

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}


def git(cwd, *a):
    import os

    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, env={**os.environ, **ENV})


@pytest.fixture
def laptops(tmp_path, monkeypatch):
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "--bare", "-b", "main", str(remote))
    seed = tmp_path / "seed"
    seed.mkdir()
    git(seed, "init", "-b", "main")
    (seed / "README").write_text("x")
    git(seed, "add", "-A")
    git(seed, "commit", "-m", "init")
    git(seed, "remote", "add", "origin", str(remote))
    git(seed, "push", "-u", "origin", "main")
    labs = {}
    for name in ("a", "b"):
        repo = tmp_path / f"repo_{name}"
        git(tmp_path, "clone", str(remote), str(repo))
        labs[name] = {"repo": repo, "data": tmp_path / f"data_{name}"}
    monkeypatch.setattr(settings, "sync_enabled", True)
    monkeypatch.setattr(sync, "_git", _env_git(sync._git))

    def use(name):
        monkeypatch.setattr(settings, "repo_dir", labs[name]["repo"])
        monkeypatch.setattr(settings, "data_dir", labs[name]["data"])
        init_db()
    return use


def _env_git(orig):
    import os

    def run(*args, **kw):
        for k, v in ENV.items():
            os.environ[k] = v
        return orig(*args, **kw)
    return run


def png(color):
    b = io.BytesIO()
    Image.new("RGB", (40, 40), color).save(b, "PNG")
    return b.getvalue()


def doc_types():
    with connect() as c:
        return sorted(r["doc_type"] for r in c.execute("SELECT doc_type FROM document"))


def test_documents_and_answers_flow_both_ways_and_merge_by_field(laptops):
    laptops("a")
    cases.save_facts(engine.CaseFacts(petitioner_us_citizen=True, free_to_marry=True))
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Alpha", given_name="Ann")))
    documents.save_upload(png("white"), "a.png", "us_citizenship_evidence")
    sync.sync_now()

    laptops("b")
    sync.sync_now()
    assert doc_types() == ["us_citizenship_evidence"]
    assert cases.get_facts().petitioner_us_citizen is True
    assert identity.get().petitioner.family_name == "Alpha"
    assert documents.list_documents()[0]["display_name"] == "a.png"

    # B and A change different fields at the same time: both survive
    f = cases.get_facts()
    cases.save_facts(f.model_copy(update={"used_imb": False}))
    documents.save_upload(png("black"), "b.png", "i134")
    sync.sync_now()
    laptops("a")
    f = cases.get_facts()
    cases.save_facts(f.model_copy(update={"petitioner_previously_married": True}))
    sync.sync_now()
    f = cases.get_facts()
    assert (f.used_imb, f.petitioner_previously_married, f.free_to_marry) == (False, True, True)
    assert doc_types() == ["i134", "us_citizenship_evidence"]

    # a delete on A reaches B
    documents.delete(documents.list_documents()[0]["id"])
    sync.sync_now()
    laptops("b")
    sync.sync_now()
    assert doc_types() == ["us_citizenship_evidence"] or doc_types() == ["i134"]
    assert len(documents.list_documents()) == 1
    laptops("a")
    sync.sync_now()
    assert len(documents.list_documents()) == 1


def test_same_field_conflict_keeps_the_later_syncer(laptops):
    laptops("a")
    cases.save_facts(engine.CaseFacts(free_to_marry=True))
    sync.sync_now()
    laptops("b")
    sync.sync_now()
    cases.save_facts(cases.get_facts().model_copy(update={"free_to_marry": False}))
    sync.sync_now()
    laptops("a")
    cases.save_facts(cases.get_facts().model_copy(update={"free_to_marry": None}))
    sync.sync_now()          # A syncs second, so A's value stands
    assert cases.get_facts().free_to_marry is None
    laptops("b")
    sync.sync_now()
    assert cases.get_facts().free_to_marry is None


def test_nothing_readable_in_the_repo(laptops):
    laptops("a")
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Zzyzxson", dob="1990-01-02")))
    documents.save_upload(png("white"), "secret-name.png", "us_citizenship_evidence")
    sync.sync_now()
    blob = b"".join(p.read_bytes() for p in (settings.repo_dir / "sync").rglob("*") if p.is_file())
    assert b"Zzyzxson" not in blob and b"1990-01-02" not in blob and b"secret-name" not in blob


def test_offline_keeps_changes_and_reports(laptops, monkeypatch):
    laptops("a")
    cases.save_facts(engine.CaseFacts(free_to_marry=True))
    git(settings.repo_dir, "remote", "set-url", "origin", "/nonexistent/remote.git")
    st = sync.sync_now()
    assert st["error"] and "Could not reach" in st["error"]
    assert cases.get_facts().free_to_marry is True      # local data untouched
