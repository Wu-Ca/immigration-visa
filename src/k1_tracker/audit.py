from .db import connect


def log(event: str, detail: str = "") -> None:
    """Record an event. Never put raw PII or secrets in `detail`."""
    with connect() as conn:
        conn.execute("INSERT INTO audit_log (event, detail) VALUES (?, ?)", (event, detail))
