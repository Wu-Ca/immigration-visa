"""Local K-1 visa case tracker."""


def main() -> None:
    import uvicorn

    from .config import settings

    # Local-only by design: never bind to anything but loopback.
    uvicorn.run("k1_tracker.main:app", host="127.0.0.1", port=settings.port)
