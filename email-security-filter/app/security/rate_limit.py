import time
from collections import defaultdict, deque

WINDOW_SECONDS = 60
_hits: dict[tuple[str, str], deque] = defaultdict(deque)  # (client, route) -> request times


def allow(client: str, route: str, limit: int) -> bool:
    """True if this client may make one more `route` request in the current minute."""
    now = time.monotonic()
    hits = _hits[(client, route)]
    while hits and hits[0] <= now - WINDOW_SECONDS:
        hits.popleft()  # forget requests older than window
    if len(hits) >= limit:
        return False
    hits.append(now)
    return True


def reset() -> None:
    """Forget every client (used by the tests)."""
    _hits.clear()
