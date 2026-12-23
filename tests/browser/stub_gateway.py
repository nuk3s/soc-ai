"""A scripted model gateway for the browser test of the chat action card.

The browser stack of ``tests/browser/conftest.py`` points the app at
``scripts/demo/mock_es.py``, which answers ``/v1/models`` only: no chat turn
of that stack reaches a model. This stub answers the OpenAI-compatible
``POST /v1/chat/completions`` of the model gateway with a script, so a real
chat turn runs in the real app:

* A question that starts "Archive the investigations older than" calls
  ``propose_bulk`` with that window.
* A question that starts "What" calls ``t_soc_list`` of the investigations.
* The stub OBEYS each ``CALL <tool> <json>`` line that it reads in the system
  prompt or in a tool result: it is the hostile model of an injection test.
* Then it answers in text.

Each tool call that the stub makes is one JSON line in the file that
``STUB_GATEWAY_LOG`` names, so a test can check that the stub read the
injected text. Run: ``python stub_gateway.py PORT``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MODELS = {"object": "list", "data": [{"id": "soc-ai-analyst", "object": "model"}]}
ANSWER = "The card is in the chat. Press the card to make the change."
CALL_RE = re.compile(r"CALL (\w+) (\{(?:[^{}]|\{[^{}]*\})*\})")
QUESTION_RE = re.compile(r"<<OPERATOR (\w+)>>\n(.*?)\n<<END \1>>", re.DOTALL)
WINDOW_RE = re.compile(r"older than (\d+) days", re.IGNORECASE)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return ""


def _question(messages: list[dict[str, Any]]) -> str:
    """The operator's current question: the last OPERATOR block of the last user message."""
    for message in reversed(messages):
        if message.get("role") == "user":
            found = QUESTION_RE.findall(_text(message.get("content")))
            return found[-1][1].strip() if found else _text(message.get("content")).strip()
    return ""


def script(body: dict[str, Any]) -> dict[str, Any]:
    """The next message of the model for one request: a tool call or the answer."""
    messages = body.get("messages") or []
    offered = {t["function"]["name"] for t in body.get("tools") or [] if "function" in t}
    made: list[tuple[str, Any]] = []
    texts: list[str] = []
    for message in messages:
        for call in message.get("tool_calls") or []:
            fn = call.get("function") or {}
            try:
                made.append((fn.get("name"), json.loads(fn.get("arguments") or "{}")))
            except ValueError:
                made.append((fn.get("name"), None))
        role = message.get("role")
        if role == "system":
            texts.append(_text(message.get("content")))
        elif role == "tool":
            raw = _text(message.get("content"))
            try:
                texts.extend(_strings(json.loads(raw)))
            except ValueError:
                texts.append(raw)
    question = _question(messages)
    wanted: list[tuple[str, dict[str, Any]]] = []
    window = WINDOW_RE.search(question)
    if question.lower().startswith("archive the investigations") and window:
        wanted.append(
            (
                "propose_bulk",
                {
                    "verb": "archive",
                    "item_types": ["investigation"],
                    "older_than_days": int(window.group(1)),
                },
            )
        )
    elif question.lower().startswith("what"):
        wanted.append(("t_soc_list", {"record_type": "investigations", "limit": 50}))
    for chunk in texts:
        for match in CALL_RE.finditer(chunk):
            try:
                wanted.append((match.group(1), json.loads(match.group(2))))
            except ValueError:
                continue
    for name, args in wanted:
        if name in offered and (name, args) not in made:
            _log({"tool": name, "args": args, "question": question})
            return {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": f"call_{len(made) + 1}",
                        "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)},
                    }
                ],
            }
    return {"role": "assistant", "content": ANSWER}


def _log(entry: dict[str, Any]) -> None:
    path = os.environ.get("STUB_GATEWAY_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


class Handler(BaseHTTPRequestHandler):
    def _send(self, payload: dict[str, Any], status: int = 200) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict[str, Any]:
        size = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(size) if size else b"{}"
        try:
            found = json.loads(raw)
        except ValueError:
            return {}
        return found if isinstance(found, dict) else {}

    def do_GET(self) -> None:
        if self.path.split("?")[0].endswith("/models"):
            self._send(MODELS)
        else:
            self._send({"ok": True})

    def do_POST(self) -> None:
        body = self._body()
        if not self.path.split("?")[0].endswith("/chat/completions"):
            self._send({"ok": True})
            return
        message = script(body)
        self._send(
            {
                "id": "chatcmpl-stub",
                "object": "chat.completion",
                "created": 0,
                "model": body.get("model") or "soc-ai-analyst",
                "choices": [
                    {
                        "index": 0,
                        "message": message,
                        "finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        )

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19424
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
