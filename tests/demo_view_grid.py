"""A stand-in for the fake grid of the interactive demo, for the tests of the app side.

It serves the contract of ``X-Demo-View``: one base that no request changes, one
private view for each token, and a reader that writes nothing. The query engine
and the memory of writes come from ``scripts/demo/mock_es.py``. The product has
its own program, ``scripts/demo/demo_grid.py``. This file is for tests only.
"""

from __future__ import annotations

import json
import re
import threading
import urllib.parse
from collections import Counter
from http.server import ThreadingHTTPServer
from typing import Any

from scripts.demo import mock_es
from soc_ai.demo import limits
from soc_ai.demo.fixtures import DEFAULT_FIXTURES

_VIEW_PATH = re.compile(r"/demo-view/(.*)")


class _View(mock_es.WriteMemory):
    """The writes of one view. All views share the documents and their index.

    The product shares them too (``Sample`` in ``scripts/demo/demo_grid.py``). A write
    puts a changed copy of a document in the memory of its view.
    """

    def __init__(self, base: mock_es.FixtureGrid, terms: mock_es.TermIndex) -> None:
        super().__init__(base)
        self._terms = terms


class ViewGrid(ThreadingHTTPServer):
    """The server. ``views`` holds the live views, ``seen`` counts the requests by view."""

    daemon_threads = True

    def __init__(self, port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.base = mock_es.testbed_grid(mock_es.load_fixture(DEFAULT_FIXTURES))
        self.terms = mock_es.TermIndex(self.base.docs)
        self.reader = _View(self.base, self.terms)
        mock_es.MEMORY = self.reader  # a switch of the query engine reads this name
        self.views: dict[str, _View] = {}
        self.seen: Counter[str] = Counter()
        # Each write that came with no view. A copy must never cause one.
        self.reader_writes: list[str] = []
        self.lock = threading.Lock()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def start(self) -> ViewGrid:
        # ``stop`` waits for the end of one poll. The default is 0.5 s.
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        mock_es.MEMORY = None


class _Handler(mock_es.TestbedHandler):
    server: ViewGrid

    def log_message(self, *_args: Any) -> None:
        return

    def _manage(self, token: str) -> None:
        grid = self.server
        self._body()
        with grid.lock:
            if self.command == "PUT":
                if not re.fullmatch(limits.GRID_VIEW_TOKEN_PATTERN, token):
                    status = 400
                elif token in grid.views:
                    status = 409
                else:
                    grid.views[token] = _View(grid.base, grid.terms)
                    status = 201
            elif self.command == "DELETE":
                status = 204 if grid.views.pop(token, None) else 410
            else:
                status = 404
        self._send_raw(b"" if status == 204 else b"{}", "application/json", status)

    def _view(self) -> tuple[_View, bool]:
        named = self.headers.get_all(limits.GRID_VIEW_HEADER) or []
        self.server.seen[named[0] if named else ""] += 1
        if not named:
            return self.server.reader, False
        view = self.server.views.get(named[0]) if len(named) == 1 else None
        if view is None:
            raise mock_es.Refused(410, "The view is gone.")
        return view, True

    def _route(self) -> None:
        raw, _, query = self.path.partition("?")
        path = urllib.parse.unquote(raw)
        managed = _VIEW_PATH.fullmatch(path)
        if managed:
            self._manage(managed[1])
            return
        params = dict(urllib.parse.parse_qsl(query))
        read = self._body()
        body = read if isinstance(read, dict) else {}
        try:
            view, private = self._view()
            reads = self.command == "GET" or path.endswith(("_search", "_count", "_mget"))
            if path.startswith("/api/case") or path == "/api/events/ack":
                if not private:
                    self.server.reader_writes.append(f"{self.command} {path}")
                    raise mock_es.Refused(403, "The reader writes nothing.")
                self._soc_api(view, path.rstrip("/"), params, body)
            elif "/self-service/login" in path:
                self._login(path)
            elif path == "/api/info":
                self._send({"version": "3.0.0", "srvToken": mock_es.SRV_TOKEN})
            elif not private and not reads:
                self.server.reader_writes.append(f"{self.command} {path}")
                self._send({"acknowledged": True, "result": "created", "_index": "x"}, status=201)
            else:
                self._elastic(view, path, params, body)
        except mock_es.Refused as refused:
            text = refused.body if isinstance(refused.body, str) else json.dumps(refused.body)
            self._send_raw(text.encode(), "application/json", refused.status)

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("X-Elastic-Product", "Elasticsearch")
        self.send_header("Content-Length", "0")
        self.end_headers()
