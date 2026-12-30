"""A test server that ends as soon as its test does."""

from __future__ import annotations

import threading
from socketserver import BaseServer

# ``shutdown`` waits until the server looks at its end again. The default look is each
# 0.5 seconds, and the tests of the testbed start several hundred servers.
POLL_S = 0.02


def serve_in_thread(server: BaseServer) -> threading.Thread:
    """Serve in the background until ``server.shutdown()``."""
    thread = threading.Thread(target=server.serve_forever, args=(POLL_S,), daemon=True)
    thread.start()
    return thread
