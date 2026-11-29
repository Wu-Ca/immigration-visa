"""CLI: python -m k1_tracker.kb [install-model|refresh|inbox|status|search <query>]"""
import sys

from . import ingest, store


def main(argv: list[str]) -> int:
    from ..config import harden_process

    harden_process()  # owner-only files, same as the app
    cmd = argv[0] if argv else "status"
    if cmd == "install-model":
        store.default_embedder(download=True)
        print(f"Model installed in {store.model_dir()}")
    elif cmd == "refresh":
        store.default_embedder(download=True)  # refresh is an explicit user command, so downloading is allowed
        for k, v in ingest.refresh().items():
            print(f"{v:10} {k}")
    elif cmd == "inbox":
        for k, v in ingest.import_inbox().items():
            print(f"{v:10} {k}")
    elif cmd == "search":
        store.init_kb()
        for h in store.search(" ".join(argv[1:]), store.default_embedder()):
            print(f"[{h['distance']:.3f}] {h['title']} ({h['fetched_at'][:10]})\n  {h['text'][:200]!r}\n")
    else:
        store.init_kb()
        for s in store.list_sources():
            print(f"{s['key']:28} {s['fetched_at'][:10]} {s['origin']:7} {s['url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
