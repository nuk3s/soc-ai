"""The chat TURN ENGINE — one read-only agent turn, shared by every chat shape.

soc-ai has more than one conversational surface (per-investigation chat, hunt
follow-ups, the dashboard general chat) and they differ only in what ANCHORS the
turn and where the answer is stored. Everything else — attaching the egress
guard and sanitizing at that boundary, composing the system prompt, reporting
live tool progress, bounding the run with a wall clock, closing the grounding
loop, redacting what stays ungrounded, refusing fabricated tool citations,
resolving the pending row on every terminal path — is identical.

It did not stay identical when it was copied. ``hunt_console_manager`` forked
``chat_manager`` and the hunt chat therefore has no progress reporting, no
grounding check and no regrounding loop: it missed both features shipped
2026-08-06 because they landed in the original only. This module is the
un-forked half, so the next chat shape inherits the guardrails instead of
re-deriving them.

The shape-specific half arrives as a :class:`ChatTurnSpec`. The engine NEVER
touches a store: it persists exclusively through the spec's callables, which is
what keeps it from re-acquiring a favourite table.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from pydantic_ai import Agent, capture_run_messages
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import Model
from pydantic_ai.usage import UsageLimits

from soc_ai.agent._partial_replay import repair_dangling_tool_calls, replay_reasoning_context
from soc_ai.agent.chat_agent import CHAT_SYSTEM_PROMPT, build_chat_agent
from soc_ai.agent.console_prose import console_prose
from soc_ai.agent.context import InvestigationContext
from soc_ai.agent.egress_guard import EgressGuard, egress_ledger
from soc_ai.agent.guarded_model import guarded_model, static_text
from soc_ai.agent.models import build_investigator_model
from soc_ai.agent.narrative_grounding import (
    NOTHING_GROUNDED_REPLY,
    check_narrative_grounding,
    redact_ungrounded,
    regrounding_instruction,
    strip_correction_talk,
    strip_sentences,
)
from soc_ai.agent.prompts import oql_primer_block
from soc_ai.agent.run_deadline import run_deadline
from soc_ai.agent.toolset import GRID_UNAVAILABLE_REASON, QUERY_REJECTED_REASON, unwrap_untrusted
from soc_ai.run_meter import _tool_read_failed
from soc_ai.so_client.inventory import inventory_prompt_block
from soc_ai.webui.chat_fixed import (
    CardFacts,
    align_with_cards,
    align_with_verdict,
    fixed_reply,
    name_cards,
    plain_mechanics,
    secret_rest,
)
from soc_ai.webui.probes import _scrub
from soc_ai.webui.timeline_labels import is_tool_error

if TYPE_CHECKING:
    from soc_ai.webui.chat_actions.propose import ActionSink
    from soc_ai.webui.inproc import Caller

_LOGGER = logging.getLogger(__name__)

# Strong refs for in-flight progress writes — asyncio only holds weak refs to
# tasks, so without this a write can be garbage-collected before it commits.
_PROGRESS_TASKS: set[asyncio.Task[None]] = set()

# Tool-call-shaped citations the model sometimes fabricates on a zero-tool turn
# ("verified by the tools", `t_enrich_ip(...)`). If meta.tools is empty and the
# prose contains these, the answer is claiming evidence it never produced.
_FABRICATED_TOOL_CITATION_RE = re.compile(
    r"\bt_[a-z][a-z0-9_]*\s*\(|verified by the tool|evidence citations?\b",
    re.IGNORECASE,
)

# Same shapes as above, widened for REDACTION rather than detection: consumes
# the full `t_xxx(args)` call through its closing paren, and "tool(s)" /
# "citation(s)" whole, so the stripped list records the whole citation. Kept
# separate from the detection regex above so widening this one can never
# change what a zero-tool turn gets FLAGGED for — only what gets redacted once
# it is.
_FABRICATED_CITATION_REDACT_RE = re.compile(
    r"\bt_[a-z][a-z0-9_]*\s*\([^)]*\)|verified by the tools?|evidence citations?",
    re.IGNORECASE,
)

MAX_HISTORY = 12  # prior turns embedded into the prompt

# The most tool calls of one agent run (plan 2026-12-15, decision 17). A hostile
# tool result can tell the model to call tools in a loop; the limit ends the run
# like the wall clock does, with a partial answer from the results so far.
# pydantic-ai also keeps its default request_limit of 50.
TOOL_CALLS_LIMIT = 30

# The tools whose result and arguments are no evidence. A proposal is the
# model's own suggestion: its arguments and its answer must never ground a
# claim of the answer (the grounding corpus is _tool_returns and
# _tool_call_args).
PROPOSAL_TOOLS: frozenset[str] = frozenset(
    {"propose_verdict", "propose_hunt", "propose_bulk", "propose_action"}
)

# The role of a prior message by another analyst of a shared thread. The turn
# prompt puts it between DATA markers: it is no request of this operator.
OTHER_USER_ROLE = "user_other"

# The markers of one turn (plan decision 17). The operator's own messages stand
# between OPERATOR and END, the seed and each earlier answer between DATA and
# END, each with a code that is new for the turn. A payload that holds a marker
# word has it broken (escape_markers), so no text can open or close a block.
_MARKER_RE = re.compile(r"<<(\s*)(DATA|END|OPERATOR)", re.IGNORECASE)

# Wall clock for the TAIL that runs after the agent has already produced an
# answer: the grounding re-check, ground-or-strip redaction, finalize_meta,
# and spec.finish's DB write. Normally sub-millisecond sync code plus one DB
# round trip — but it sits entirely OUTSIDE the `asyncio.timeout(spec.timeout_s)`
# block that bounds the agent run (that block ends the instant agent.run()
# returns), so nothing bounded it at all. A live incident (2026-08-21) left a
# turn's answer already generated but its pending row unresolved for several
# minutes while this tail contended with a concurrent background job for the
# same SQLite database; nothing here would have caught it even if the
# contention had never cleared. Small and fixed rather than derived from
# spec.timeout_s: this phase's real work is orders of magnitude cheaper than
# the agent run it follows, so it does not need — and should not get — that
# budget too.
_TAIL_TIMEOUT_S = 20

# Wall clock for the partial answer. When the agent run hits ``spec.timeout_s``
# after its tools already returned results, a no-tools pass writes an answer
# from those results. The range chat of 2026-10-19 ran 12 event queries,
# timed out at 300 s and showed only "ran out of time": every result was
# discarded. The reaper adds this budget to the chat age, so it does not
# reap a turn while the partial answer is written.
PARTIAL_ANSWER_TIMEOUT_S = 60

# The progress entry the partial pass writes, so the panel names the step.
PARTIAL_ANSWER_STEP = "partial_answer"

# What a tool call that the deadline cut off returns in the replayed
# transcript. The partial pass reads it as "no result".
_PARTIAL_CLOSURE_CONTENT = "Not run. The time for the question ran out."

# The instructions of the partial pass. ``instructions=`` reaches the model on
# every request, also with a replayed history (see build_hunt_synthesizer).
PARTIAL_ANSWER_INSTRUCTIONS = (
    "The time or the tool calls for this question are over. You cannot call a tool now. "
    "Answer the analyst's question from the tool results above and the context only. "
    "Say which part of the question those results do not answer. "
    "Do not state a fact that no tool result and no context line states."
)


class FinishRow(Protocol):
    """Write the turn's terminal row. The engine's ONLY persistence surface."""

    async def __call__(self, *, content: str, status: str, meta: dict[str, Any] | None) -> None: ...


class SetProgress(Protocol):
    """Record the tools called so far on the still-pending row (cosmetic)."""

    async def __call__(self, tools: list[str]) -> None: ...


class BuildAgent(Protocol):
    """Build the turn's agent. A seam, not a convenience: the chat shapes differ
    in which proposal tool they register (``propose_verdict`` vs none)."""

    def __call__(
        self, model: Model, ctx: InvestigationContext, system_prompt: str
    ) -> Agent[None, str]: ...


def _default_build_agent(
    model: Model, ctx: InvestigationContext, system_prompt: str
) -> Agent[None, str]:
    """Read-only chat agent with no proposal tool (the hunt-chat shape)."""
    return build_chat_agent(model, ctx, system_prompt=system_prompt)


@dataclass(slots=True)
class TurnInputs:
    """What preparing one turn produced — the anchor and the agent to run.

    Separate from :class:`ChatTurnSpec` because preparing a turn does real I/O
    (loading the investigation, fetching alert context, reading the grid's
    inventory) and can fail; the engine has to be able to write a terminal row
    for that failure, so the persistence callables must exist BEFORE this does.
    """

    ctx: InvestigationContext
    # The anchor block embedded in the system prompt. Also the corpus the
    # grounding check compares the answer against, so anything legitimately
    # stated without a tool call has to be in here.
    seed_context: str
    question: str
    prior: list[tuple[str, str]] = field(default_factory=list)
    # Template containing a single ``{context}`` placeholder.
    system_prompt: str = CHAT_SYSTEM_PROMPT
    # ``"hunt"`` swaps the alert-triage OQL examples for telemetry-first ones —
    # sweep-shaped chats should slice datasets, not pivot from an alert.
    oql_flavor: str = "triage"
    # Whether the engine appends the grid's dataset inventory to the system
    # prompt. A shape sets False when its seed_context ALREADY carries the
    # inventory — the general chat must, because seed_context is the corpus the
    # grounding check grades against, and without it the answer to "what
    # datasets do I have" ships with an Unverified caveat. Default True keeps
    # the investigation/hunt prompts byte-identical.
    append_inventory: bool = True
    build_agent: BuildAgent | None = None
    # Post-answer hook: (meta, tool_evidence, egress_guard). Where a shape drains
    # its proposal sink and stamps its own ``meta.kind``.
    finalize_meta: Callable[[dict[str, Any], list[dict[str, Any]], Any], None] | None = None
    # The chat actions of the turn, or None for a turn with no caller. The
    # engine registers the store tools from it and applies its sink in the
    # tail, for every chat shape alike.
    actions: ChatActions | None = None
    # Structured data the seed describes in prose (the investigation chat
    # passes its enriched alert). With the cloud redaction on, the egress
    # guard learns its field values before it sanitizes the system prompt.
    # Never sent to the model itself.
    egress_seed: Any = None
    # The label map of the earlier turns of the same chat
    # (:func:`earlier_egress_labels`). With the cloud redaction on, the guard
    # of this turn starts from it, so a name that an earlier turn replaced is
    # replaced in the earlier answers too (finding D9).
    egress_labels: Any = None


@dataclass(slots=True)
class ChatTurnSpec:
    """One chat shape's contract with the turn engine."""

    row_id: int
    # Identifies the turn in logs ("inv=abc123", "thread=analyst@lab").
    label: str
    # Wall clock for the agent run. Per-shape state, not a settings lookup: the
    # hunt chat's budget is minutes where the investigation chat's is seconds.
    timeout_s: float
    finish: FinishRow
    prepare: Callable[[], Awaitable[TurnInputs | None]]
    # None disables live progress. A shape opts in by supplying the writer for
    # its own table.
    set_progress: SetProgress | None = None


def new_nonce() -> str:
    """The code of the markers of one turn."""
    return secrets.token_hex(8)


def escape_markers(text: str) -> str:
    """Break each marker word in ``text``, so a payload cannot open or close a block."""
    return _MARKER_RE.sub(lambda m: f"< <{m.group(1)}{m.group(2)}", text)


def data_block(text: str, nonce: str) -> str:
    """``text`` between the DATA markers of the turn."""
    return f"<<DATA {nonce}>>\n{escape_markers(text)}\n<<END {nonce}>>"


def _static_as_sent(template: str, sent: str, nonce: str) -> list[str]:
    """The text of *template* around its data block, as it stands in *sent*.

    The egress guard reads the whole prompt, so it can change the template too:
    a private address in an example, or a name of the seed that is a word of
    the template. The code of the markers shows where the data block stands in
    the changed text. The seed cannot hold the code.
    """
    first, last = sent.find(nonce), sent.rfind(nonce)
    if first < 0:
        return static_text(template, "context")
    return [sent[:first], sent[last + len(nonce) :]]


def operator_block(text: str, nonce: str) -> str:
    """The operator's own words between the OPERATOR markers of the turn."""
    return f"<<OPERATOR {nonce}>>\n{escape_markers(text)}\n<<END {nonce}>>"


_SPEAKERS = {"user": "Analyst", OTHER_USER_ROLE: "Another analyst"}


def build_turn_prompt(
    prior: list[tuple[str, str]], question: str, *, nonce: str | None = None
) -> str:
    """Fold the bounded prior turns into the new question.

    With ``nonce`` each message stands between the markers of the turn: the
    operator's own messages as OPERATOR, each earlier answer and each message
    of another analyst as DATA. With no nonce the text has no markers.
    """

    def _wrap(role: str, content: str) -> str:
        if nonce is None:
            return content
        if role == "user":
            return operator_block(content, nonce)
        return data_block(content, nonce)

    asked = _wrap("user", question)
    if not prior:
        return asked
    convo = "\n\n".join(
        f"{_SPEAKERS.get(role, 'You')}: {_wrap(role, content)}" for role, content in prior
    )
    return f"Conversation so far:\n{convo}\n\nAnalyst's new question: {asked}"


@dataclass(frozen=True, slots=True)
class ThreadTurn:
    """One completed message of a thread, with its author when the store holds one."""

    role: str
    content: str
    author: str | None = None
    # The id of the stored row. The turn finds the row of its own POST by it.
    id: int | None = None
    # The label map of the egress guard of the turn that wrote this answer,
    # from the meta of the row (finding D9). See :func:`earlier_egress_labels`.
    egress_labels: Any = None


def earlier_egress_labels(turns: Sequence[ThreadTurn]) -> Any:
    """The label map of the newest earlier answer of the thread that holds one.

    Each turn exports the whole map of its guard, so the newest map holds the
    names of every turn before it.
    """
    for turn in reversed(turns):
        if turn.egress_labels:
            return turn.egress_labels
    return None


def meta_egress_labels(meta: Any) -> Any:
    """The label map in the meta of a stored answer, or None."""
    return meta.get(EGRESS_LABELS_META_KEY) if isinstance(meta, dict) else None


# The meta key of the label map of a stored chat answer.
EGRESS_LABELS_META_KEY = "egress_labels"


def _same_author(author: str | None, key: str | None) -> bool:
    from soc_ai.store.action_proposals import owner_key  # noqa: PLC0415 - lazy

    return key is not None and author is not None and owner_key(author) == key


def _marked_prior(
    rows: Sequence[ThreadTurn], key: str | None, max_history: int
) -> list[tuple[str, str]]:
    """The bounded prior turns. A message of another analyst takes :data:`OTHER_USER_ROLE`."""
    prior: list[tuple[str, str]] = []
    for r in rows[-max_history:] if max_history > 0 else ():
        role = r.role
        if (
            role == "user"
            and key is not None
            and r.author is not None
            and not _same_author(r.author, key)
        ):
            role = OTHER_USER_ROLE
        prior.append((role, r.content))
    return prior


def split_thread(
    rows: Sequence[ThreadTurn],
    *,
    author: str | None,
    question_id: int | None = None,
    max_history: int = MAX_HISTORY,
) -> tuple[str, list[tuple[str, str]], tuple[str, ...]]:
    """Split a thread into (the question, the bounded prior turns, the own turns).

    ``question_id`` is the id of the user row that the POST of this turn
    wrote. The question is that row, and the turn reads only the rows before
    it. Two POSTs on one shared thread can pass the pending check at one
    moment, and the latest row is then the message of the other analyst
    (review 2026-12-15). A ``question_id`` that names no user row gives no
    question.

    With no ``question_id`` the question is the latest row, a ``user`` row on
    the live path, as in :func:`split_history`. With an ``author``, a latest
    row of another author gives no question: the message of another analyst
    is never the request of this caller.

    ``own_turns`` holds the earlier messages of ``author``, oldest first. It
    never holds the current message: the store writes that row before the
    turn starts, and it is the question. The gate of a chat action reads
    these texts only.

    A prior message of another analyst takes the role :data:`OTHER_USER_ROLE`,
    so the turn prompt puts it between DATA markers. A row with no author (a
    row from before migration 0080) and a turn with no author keep the role
    ``user``, and neither gives an own turn.
    """
    from soc_ai.store.action_proposals import owner_key  # noqa: PLC0415 - lazy

    key = owner_key(author) if author else None
    if question_id is not None:
        at = next((i for i, r in enumerate(rows) if r.id == question_id), None)
        if at is None or rows[at].role != "user":
            return "", _marked_prior(rows, key, max_history), ()
        rows = rows[: at + 1]
    if not rows or rows[-1].role != "user":
        return "", [(r.role, r.content) for r in rows], ()
    last = rows[-1]
    if key is not None and last.author is not None and not _same_author(last.author, key):
        return "", _marked_prior(rows, key, max_history), ()
    earlier = rows[:-1]
    own = tuple(r.content for r in earlier if r.role == "user" and _same_author(r.author, key))
    prior = _marked_prior(earlier, key, max_history)
    return last.content, prior, own[-max_history:] if max_history > 0 else ()


@dataclass(slots=True)
class ChatActions:
    """The chat action half of one turn: who asks, in which chat, and the proposals made.

    A manager builds one for a turn that has a caller. The engine builds the
    one :class:`~soc_ai.webui.chat_actions.propose.TurnCtx` of the turn from
    it when the agent exists (the egress guard is known then), registers the
    store tools of the chat (:mod:`soc_ai.agent.chat_store_tools`), and puts
    the proposals of ``sink`` in the meta of the answer
    (:func:`~soc_ai.webui.chat_actions.propose.apply_action_proposal_meta`).

    ``own_turns`` comes from :func:`split_thread`: the earlier messages of
    the caller only, never the current message.
    """

    caller: Caller
    app: Any
    scope_kind: str
    scope_key: str | None
    surface: str
    thread_ref: str
    own_turns: tuple[str, ...] = ()
    sink: ActionSink = field(default_factory=list)
    # The TurnCtx of the turn, from attach.
    turn: Any = None

    def attach(self, state: Any, agent: Any, ctx: InvestigationContext, question: str) -> None:
        """Build the TurnCtx of the turn and register the store tools on ``agent``."""
        from soc_ai.agent.chat_store_tools import register_chat_store_tools  # noqa: PLC0415
        from soc_ai.webui.chat_actions.propose import TurnCtx  # noqa: PLC0415

        turn = TurnCtx(
            state=state,
            caller=self.caller,
            scope_kind=self.scope_kind,
            scope_key=self.scope_key,
            question=question,
            own_turns=self.own_turns,
            surface=self.surface,
            thread_ref=self.thread_ref,
            app=self.app,
            guard=ctx.egress_guard,
        )
        self.turn = turn
        register_chat_store_tools(agent, turn, self.sink, investigation=ctx)

    def new_attempt(self) -> int:
        """Start a regrounding attempt. Returns the number of the attempt."""
        from soc_ai.webui.chat_actions.propose import new_attempt  # noqa: PLC0415

        if self.turn is None:
            return 0
        new_attempt(self.turn)
        return int(self.turn.tally.get("attempt", 0))

    async def keep_attempt(self, attempt: int) -> None:
        """Keep the cards of the attempt whose answer the turn stores."""
        from soc_ai.webui.chat_actions.propose import keep_attempt  # noqa: PLC0415

        if self.turn is not None:
            await keep_attempt(self.turn, self.sink, attempt)

    async def card_lines(self) -> list[str]:
        """The state of each earlier card of this author in this thread."""
        from soc_ai.webui.chat_actions.propose import thread_cards  # noqa: PLC0415

        if self.turn is None:
            return []
        try:
            return await thread_cards(self.turn)
        except Exception:  # the lines help the model; a failed read is no failed turn
            _LOGGER.warning("chat: the cards of the thread were not read", exc_info=True)
            return []

    def card_facts(self) -> list[CardFacts]:
        """The action, the label, the sample and the filter lines of each card of the answer.

        :func:`~soc_ai.webui.chat_fixed.align_with_cards` compares a no-card
        sentence of the model with them.
        """
        from soc_ai.webui.chat_actions.propose import MAX_PER_TURN  # noqa: PLC0415

        facts: list[CardFacts] = []
        for ref in [r for r in self.sink if not r.withdrawn][:MAX_PER_TURN]:
            sample = [s for s in ref.answer.get("sample") or [] if isinstance(s, dict)]
            facts.append(
                CardFacts(
                    action=ref.action,
                    label=str(ref.answer.get("label") or ""),
                    types=tuple(str(s.get("type") or "") for s in sample if s.get("type")),
                    ids=tuple(str(s.get("id") or "") for s in sample if s.get("id")),
                    lines=tuple(str(x) for x in ref.answer.get("filter") or [] if x),
                )
            )
        return facts

    def card_ids(self) -> set[int]:
        """The ids of the cards of the answer."""
        from soc_ai.webui.chat_actions.propose import MAX_PER_TURN  # noqa: PLC0415

        return {r.id for r in [r for r in self.sink if not r.withdrawn][:MAX_PER_TURN]}

    def unmet_refusal(self) -> bool:
        """Whether the attempt refused an action that no card of the answer holds."""
        from soc_ai.webui.chat_actions.propose import unmet_refusal  # noqa: PLC0415

        return self.turn is not None and unmet_refusal(self.turn, self.sink)

    def refusal_line(self, attempt: int) -> str | None:
        """The sentence for the operator when the last proposal of the attempt was refused."""
        return None if self.turn is None else self.turn.said.get(attempt)

    def finalize(self, meta: dict[str, Any]) -> None:
        """Put the proposals of the turn in the meta of the answer."""
        from soc_ai.webui.chat_actions.propose import (  # noqa: PLC0415
            apply_action_proposal_meta,
        )

        apply_action_proposal_meta(meta, self.sink)


def split_history(
    history: list[tuple[str, str]], *, max_history: int = MAX_HISTORY
) -> tuple[str, list[tuple[str, str]]]:
    """Split a stored thread into (this turn's question, bounded prior turns).

    The question is the latest row and is always a ``user`` row on the live path
    — the POST handler writes it immediately before spawning the turn. Anything
    else means the thread is in a shape we did not write (a reaped row, a
    hand-edited DB), so the turn runs with an empty question rather than
    silently answering an older question again.
    """
    if history and history[-1][0] == "user":
        return history[-1][1], history[:-1][-max_history:]
    return "", history


def _tool_names(messages: list[Any]) -> list[str]:
    """Tool names called in a message log, oldest first."""
    names: list[str] = []
    for msg in messages:
        for part in getattr(msg, "parts", []) or []:
            if type(part).__name__ == "ToolCallPart":
                name = getattr(part, "tool_name", "")
                if name:
                    names.append(name)
    return names


def _tool_returns(messages: list[Any]) -> list[dict[str, Any]]:
    """[{tool, result}] from a message log. A proposal is not evidence.

    A chat tool result arrives in the ``untrusted`` envelope
    (:func:`soc_ai.agent.toolset.untrusted`). The grounding check reads the
    data inside it: an envelope left on changes the text the check compares,
    and a grounded answer would lose its grounding.
    """
    out: list[dict[str, Any]] = []
    for msg in messages:
        for part in getattr(msg, "parts", []) or []:
            if type(part).__name__ == "ToolReturnPart":
                tool_for = getattr(part, "tool_name", None)
                content = unwrap_untrusted(getattr(part, "content", None))
                if tool_for and tool_for not in PROPOSAL_TOOLS and content is not None:
                    out.append({"tool": tool_for, "result": str(content)})
    return out


def _tool_call_args(messages: list[Any]) -> list[dict[str, Any]]:
    """[{tool, args}] from a message log. A proposal's arguments are no evidence."""
    out: list[dict[str, Any]] = []
    for msg in messages:
        for part in getattr(msg, "parts", []) or []:
            if type(part).__name__ != "ToolCallPart":
                continue
            tool_for = getattr(part, "tool_name", None)
            args = getattr(part, "args", None)
            if isinstance(args, str):
                with contextlib.suppress(ValueError):
                    args = json.loads(args)
            if tool_for and tool_for not in PROPOSAL_TOOLS and isinstance(args, dict):
                out.append({"tool": tool_for, "args": args})
    return out


def _call_key(args: Any) -> str:
    """The arguments of a tool call as one text, so the same call gives the same key."""
    if isinstance(args, str):
        with contextlib.suppress(ValueError):
            args = json.loads(args)
    return json.dumps(args, sort_keys=True, default=str)


def _grid_failed(result: Any) -> bool:
    """Whether the grid did not answer the read behind one tool result.

    A query that the grid rejected, a refusal of soc-ai and a failure of
    another service are no failure of the grid. A list of the chat holds the
    reason of its route in ``error`` (``chat_actions.views``).
    """
    if not is_tool_error(result):
        return False
    return result["error"] == GRID_UNAVAILABLE_REASON or _tool_read_failed({"result": result})


def _grid_rejected(result: Any) -> bool:
    """Whether the grid answered that the query behind one tool result is wrong.

    A list of the chat holds the reason of its route in ``error``, and a read
    tool holds it in ``reason``.
    """
    return is_tool_error(result) and QUERY_REJECTED_REASON in (
        result["error"],
        result.get("reason"),
    )


# One read of a turn: the tool with its arguments.
_ReadKey = tuple[str, str]


def _read_steps(messages: list[Any]) -> list[list[tuple[_ReadKey, Any]]]:
    """The reads of a message log and their results, one list for each step of the model.

    A step holds the calls that the model wrote together. A proposal is no read.
    A duplicate record is left out: soc-ai does not send the same call again, so
    the record says nothing of the grid.
    """
    steps: list[list[tuple[_ReadKey, Any]]] = []
    args_of: dict[str, str] = {}
    for msg in messages:
        step: list[tuple[_ReadKey, Any]] = []
        for part in getattr(msg, "parts", []) or []:
            call_id = str(getattr(part, "tool_call_id", "") or "")
            if type(part).__name__ == "ToolCallPart":
                args_of[call_id] = _call_key(getattr(part, "args", None))
                continue
            tool = getattr(part, "tool_name", None)
            if type(part).__name__ != "ToolReturnPart" or not tool or tool in PROPOSAL_TOOLS:
                continue
            result = unwrap_untrusted(getattr(part, "content", None))
            if not (isinstance(result, dict) and result.get("duplicate_call") is True):
                step.append(((str(tool), args_of.get(call_id, call_id)), result))
        if step:
            steps.append(step)
    return steps


@dataclass
class _LostReads:
    """The reads whose data an answer does not hold, by tool and arguments.

    ``failed`` are the reads that the grid did not answer. The same call that the
    grid answered later is no failure. ``rejected`` are the queries that the grid
    rejected. The model corrects such a query with other arguments, so an answer
    of the same tool in a later step repairs it.

    A call counts one time. The turn adds each attempt to the same record,
    because a corrected answer lacks the data of the first attempt too.
    """

    failed: dict[_ReadKey, str] = field(default_factory=dict)
    rejected: dict[_ReadKey, str] = field(default_factory=dict)

    def add(self, messages: list[Any]) -> None:
        for step in _read_steps(messages):
            answered = {key[0] for key, result in step if not is_tool_error(result)}
            self.rejected = {k: t for k, t in self.rejected.items() if t not in answered}
            for key, result in step:
                if _grid_failed(result):
                    self.failed[key] = key[0]
                else:
                    self.failed.pop(key, None)
                if _grid_rejected(result):
                    self.rejected[key] = key[0]

    def put(self, meta: dict[str, Any]) -> None:
        """Store one tool name for each lost read of an answer.

        The model can write "no record" after such a read, and the footer then
        named the read as a whole one (visual dogfood, HHC-27). The console
        prints a warning line from each key.
        """
        if self.failed:
            meta["failed_tools"] = list(self.failed.values())
        if self.rejected:
            meta["rejected_tools"] = list(self.rejected.values())


# The list read whose console link a read answer shows.
_LIST_TOOL = "t_soc_list"


def _last_list_href(messages: list[Any], answer: str = "") -> str | None:
    """The console link of the last list read of a message log that answered, or None.

    The server puts it under the answer, as a card shows its own link: no
    read answer of the dogfood held a link (dogfood 2026-12-15, F3). The link
    comes from :func:`soc_ai.webui.chat_actions.views.console_href`, never
    from text of the model. An answer that names the Needs you page gets the
    link of the last read of that page: the answer counted Needs you, and
    the link opened the Leads tab of a later read (recheck of round 2,
    WALK-12).
    """
    hrefs = _list_hrefs(messages)
    if not re.search(r"\barchiv", answer, re.IGNORECASE):
        # An answer that names no archive gets no link of the archived list:
        # an answer about the rules to acknowledge linked the archived rules
        # (range test of 2026-12-21, ACK2-6).
        live = [h for h in hrefs if "archived=only" not in h]
        hrefs = live or hrefs
    if re.search(r"\bneeds you\b", answer, re.IGNORECASE):
        own = [h for h in hrefs if h.split("?", 1)[0] == "/needs-you"]
        if own:
            return own[-1]
    named = _page_of(_first_sentence(answer))
    if named is not None:
        # The page of the bottom line: an answer about the open alerts of a
        # rule linked the rule list of Needs you (ACK2-6).
        own = [h for h in hrefs if h.split("?", 1)[0] == named]
        if own:
            return own[-1]
    return hrefs[-1] if hrefs else None


# The words of the bottom line that name one list page of the console.
_PAGE_WORDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\balerts?\b|\balert groups?\b", re.IGNORECASE), "/alerts"),
    (re.compile(r"\binvestigations?\b", re.IGNORECASE), "/investigations"),
    (re.compile(r"\bcampaigns?\b", re.IGNORECASE), "/campaigns"),
    (re.compile(r"\bhunts?\b|\bleads?\b", re.IGNORECASE), "/hunts"),
    (re.compile(r"\bhosts?\b", re.IGNORECASE), "/hosts"),
    (re.compile(r"\bnotifications?\b", re.IGNORECASE), "/notifications"),
)


def _first_sentence(answer: str) -> str:
    text = re.sub(r"[*_`#>]+", "", answer or "").strip()
    return re.split(r"(?<=[.!?])\s+|\n", text, maxsplit=1)[0] if text else ""


def _page_of(sentence: str) -> str | None:
    """The one list page that a sentence names, or None for no page or for two."""
    found = {path for pattern, path in _PAGE_WORDS if pattern.search(sentence)}
    return next(iter(found)) if len(found) == 1 else None


def _list_hrefs(messages: list[Any]) -> list[str]:
    """The console link of each list read of a message log that answered, in order."""
    hrefs: list[str] = []
    for msg in messages:
        for part in getattr(msg, "parts", []) or []:
            if type(part).__name__ != "ToolReturnPart":
                continue
            if getattr(part, "tool_name", None) != _LIST_TOOL:
                continue
            content = unwrap_untrusted(getattr(part, "content", None))
            if isinstance(content, dict) and not content.get("error"):
                found = content.get("console_href")
                if isinstance(found, str) and found.startswith("/"):
                    hrefs.append(found)
    return hrefs


def _extract_tools(result: Any) -> list[str]:
    """Tool names called during the turn (for the live trace + stored meta)."""
    return _tool_names(result.all_messages())


def _extract_tool_evidence(result: Any) -> list[dict[str, Any]]:
    """[{tool, result}] from the run, for grounding a verdict proposal."""
    return _tool_returns(result.all_messages())


def _extract_tool_calls(result: Any) -> list[dict[str, Any]]:
    """[{tool, args}] from the run: the names a call used ground a claim too.

    A dataset that a zero-hit query asked for grounds the claim that the
    dataset holds nothing (``narrative_grounding.argument_names``).
    """
    return _tool_call_args(result.all_messages())


def _finish_run(result: Any, guard: Any) -> tuple[str, dict[str, Any], Any, Any]:
    """Normalize one agent run into (answer, meta, tool_evidence, tool_calls).

    Desanitizes BEFORE the grounding check so answer artifacts compare against
    seed_context / tool_evidence / tool_calls in the same (real-value) space.
    Extracted so the regrounding loop can re-derive all four per attempt.
    """
    answer = (str(result.output) or "").strip() or "(no answer produced)"
    meta: dict[str, Any] = {"tools": _extract_tools(result)}
    href = _last_list_href(result.all_messages(), answer)
    if href is not None:
        meta["console_href"] = href
    tool_evidence = _extract_tool_evidence(result)
    tool_calls = _extract_tool_calls(result)
    if guard is not None:
        answer = str(guard.desanitize_obj(answer))
        tool_evidence = guard.desanitize_obj(tool_evidence)
        tool_calls = guard.desanitize_obj(tool_calls)
    return answer, meta, tool_evidence, tool_calls


def _redact_fabricated_citations(answer: str) -> tuple[str, list[str]]:
    """Ground-or-strip for the OTHER shape a zero-tool answer can fake: not an
    ungrounded identifier (:func:`~soc_ai.agent.narrative_grounding.redact_ungrounded`
    handles that), but a citation of evidence that was never pulled — "verified
    by the tools", `t_enrich_ip(...)`. Takes out each sentence that carries a
    fabricated citation, with no placeholder in its place, and returns the
    citations it removed, so the caller can record them in meta (the trace
    keeps the receipts) the same way the artifact path does.
    """
    stripped = [m.group(0) for m in _FABRICATED_CITATION_REDACT_RE.finditer(answer)]
    redacted = strip_sentences(
        answer, lambda sentence: bool(_FABRICATED_CITATION_REDACT_RE.search(sentence))
    )
    return redacted, stripped


class _ProgressReporter:
    """Adapt the toolset's sync progress hook to the spec's async writer.

    Scheduled fire-and-forget because the callback runs inside the tool wrapper
    (sync) while the write is async. Fully guarded — a progress write must never
    break the turn producing the real answer.

    The reporter keeps the writes of its own turn, and :meth:`settle` waits for
    them before the terminal write. A progress write reads the pending row and
    then writes its meta; when the answer committed between the two, the late
    write replaced the meta of the answer, and the tools and the cards of the
    turn were gone (review 2026-12-15). The stores make the write conditional
    on ``pending`` too; this keeps the order for every store.
    """

    def __init__(self, write: SetProgress) -> None:
        self._write = write
        self._called: list[str] = []
        self._in_flight: set[asyncio.Task[None]] = set()

    def __call__(self, name: str) -> None:
        self._called.append(name)
        snapshot = list(self._called)

        async def _write() -> None:
            try:
                await self._write(snapshot)
            except Exception:  # cosmetic — never surface
                _LOGGER.debug("chat progress write failed", exc_info=True)

        with contextlib.suppress(RuntimeError):  # no running loop (sync tests)
            task = asyncio.create_task(_write())
            _PROGRESS_TASKS.add(task)
            self._in_flight.add(task)
            task.add_done_callback(_PROGRESS_TASKS.discard)
            task.add_done_callback(self._in_flight.discard)

    async def settle(self, timeout_s: float | None = None) -> None:
        """Wait for the progress writes of the turn that are still in flight.

        Bounded by ``timeout_s`` (default :data:`_PROGRESS_SETTLE_S`): a write
        that hangs is cosmetic, and the terminal row must still land.
        """
        if not self._in_flight:
            return
        limit = _PROGRESS_SETTLE_S if timeout_s is None else timeout_s
        with contextlib.suppress(Exception):
            await asyncio.wait(list(self._in_flight), timeout=limit)


# The longest wait for the progress writes of a turn before its terminal row.
_PROGRESS_SETTLE_S = 5.0


def _progress_reporter(write: SetProgress) -> _ProgressReporter:
    """The progress hook of one turn: see :class:`_ProgressReporter`."""
    return _ProgressReporter(write)


async def run_chat_turn(state: Any, spec: ChatTurnSpec) -> None:  # noqa: PLR0915, PLR0912
    """Run one chat turn end to end and resolve *spec.row_id* to a terminal row.

    Never raises: every exit — answer, timeout, failure while preparing, failure
    mid-run — goes through ``spec.finish``, because a pending row that is never
    written is a thread the analyst can never use again (the POST handler 409s
    while one is in flight).
    """
    # Which phase raised, for the handlers below to report accurately:
    # "prepare" covers spec.prepare() and the prompt build (store and grid
    # reads), "run" covers the agent-run block (model calls only, because every
    # tool catches its own grid failure), and "finalize" covers the post-answer
    # tail bounded by `_TAIL_TIMEOUT_S` (an answer that was produced but could
    # not be saved promptly, a different failure with a different message).
    stage = "prepare"
    # The start of the turn, for the real time that a late partial answer states.
    started = time.monotonic()
    # The progress hook of the turn. Each terminal write waits for its writes.
    reporter: _ProgressReporter | None = None
    try:
        settings = state.settings
        inputs = await spec.prepare()
        if inputs is None:
            # The shape already resolved the row itself — the demo
            # short-circuit, which must not build a model or touch the grid.
            return
        fixed = fixed_reply(
            inputs.question,
            prior=inputs.prior,
            own_turns=inputs.actions.own_turns if inputs.actions is not None else (),
        )
        question = inputs.question
        # The fixed sentence of a secret part, before the answer to the rest.
        lead_line = ""
        if fixed is not None:
            # A request for a secret and a bare "yes" after an offer of a
            # change get one fixed sentence and no model call (dogfood
            # 2026-12-15, F5 and F10).
            reason, text = fixed
            rest = secret_rest(inputs.question) if reason == "secret" else None
            if rest is None:
                await spec.finish(content=text, status="done", meta={"tools": [], "fixed": reason})
                return
            # The other requests of the message go on, and the model never
            # reads the secret part (round 2 dogfood, chat-C4).
            question, lead_line = rest, text
        ctx = inputs.ctx
        # Live progress: report each tool the turn calls onto the pending row so
        # the poll endpoint can show what the agent is DOING (dogfood
        # 2026-08-06 — the turn was "nothing, then everything").
        if spec.set_progress is not None:
            reporter = _progress_reporter(spec.set_progress)
            ctx.on_tool_call = reporter
        # Cloud-egress guard (opt-in): same pattern as the orchestrator/hunt
        # runner. Attach BEFORE building the agent so register_read_tools
        # wraps the tool closures. `is True` (not truthiness) so a MagicMock
        # settings double in tests can never flip redaction on.
        if settings.analyst_cloud_redaction is True and ctx.egress_guard is None:
            ctx.egress_guard = await EgressGuard.for_settings(
                settings, getattr(state, "db_sessionmaker", None)
            )
        guard = ctx.egress_guard
        # The redaction is off and the web search or the page fetch is on. The
        # ledger learns the names of the seed, so the two tools remove them from
        # what they send out (finding P7 of review 3).
        if (
            guard is None
            and inputs.egress_seed is not None
            and (ledger := egress_ledger(ctx)) is not None
        ):
            ledger.learn(inputs.egress_seed)
        # The chat agent runs OQL — append the primer + the auto-discovered dataset
        # inventory so it writes valid queries and knows what data exists on this grid.
        # A shape whose seed_context already carries the inventory opts out
        # (append_inventory=False) rather than stating the same block twice.
        # One code for the markers of this turn. The seed holds text that an
        # attacker can write (a rule name, a rationale, an observation), so it
        # stands between DATA markers. The grounding check below reads the raw
        # seed_context, never the marked one.
        nonce = new_nonce()
        primer = oql_primer_block(flavor=inputs.oql_flavor)
        sys_prompt = (
            inputs.system_prompt.format(context=data_block(inputs.seed_context, nonce)) + primer
        )
        static: list[str] = []
        inv_block = ""
        if inputs.append_inventory:
            inv_block = await inventory_prompt_block(ctx.elastic, settings)
            sys_prompt += inv_block
        if guard is not None:
            # The names the earlier turns of this chat replaced, with their
            # labels. First, so no new label takes a number of the map.
            if inputs.egress_labels is not None:
                guard.seed_labels(inputs.egress_labels)
            # The seed names the alert's users and hosts in prose, where no
            # field role marks them. Learn them from the alert first, so the
            # pass below replaces them in the prompt (finding P1 of review 3).
            if inputs.egress_seed is not None:
                guard.learn(inputs.egress_seed)
            # The names soc-ai resolved while it composed the seed, such as the
            # hostname of a dossier, before this turn built its guard.
            for identifiers in getattr(ctx, "egress_teach", None) or ():
                guard.learn(identifiers)
            # seed_context (stored verdict/rationale from real investigation
            # data) + inventory both carry internal identifiers; sanitize the
            # composed system prompt at the egress boundary. seed_context
            # itself stays RAW — the narrative-grounding check below compares
            # against it in real-value space. The OQL primer is static repo
            # text and stays out of the pass: the field-aware pass would label
            # its worked example (`workstation-01`) as a NetBIOS name.
            head = guard.sanitize_text(
                inputs.system_prompt.format(context=data_block(inputs.seed_context, nonce))
            )
            sys_prompt = head + primer + guard.sanitize_text(inv_block)
            static = [*_static_as_sent(inputs.system_prompt, head, nonce), primer]
            # Independent fail-closed residue sweep over the DYNAMIC (untrusted)
            # system-prompt fragments — the identifiers only the sweep catches
            # (NetBIOS bare hostnames, credential usernames) must not egress.
            # The STATIC template + OQL primer stay outside the sweep: the
            # primer's worked examples (`workstation-01`) are residue-shaped by
            # construction and would otherwise fail-close every turn on
            # version-controlled repo text that carries no deployment data.
            fail_closed = settings.analyst_redaction_fail_closed is True
            for fragment in (inputs.seed_context, inv_block):
                guard.check_or_raise(guard.sanitize_text(fragment), fail_closed=fail_closed)
        build = inputs.build_agent or _default_build_agent
        # The turn sends its prompts again with each request. A name of the
        # question that a tool result teaches later is replaced there (M18).
        model = guarded_model(build_investigator_model(settings), guard, static=static)
        agent = build(model, ctx, sys_prompt)
        if inputs.actions is not None:
            # The store tools of the chat, for every shape: after the build, so
            # the TurnCtx carries the egress guard attached above.
            inputs.actions.attach(state, agent, ctx, question)
        turn_prompt = build_turn_prompt(inputs.prior, question, nonce=nonce)
        cards = await inputs.actions.card_lines() if inputs.actions is not None else []
        if cards:
            # The state of each earlier card (dogfood 2026-12-15, F7). A label
            # is server text, and it stands between DATA markers all the same.
            turn_prompt += (
                "\n\nThe cards of this thread, as soc-ai stores them now. Name a card by its "
                "label, never by a number: the console shows no number on a card. A card "
                "with the state done changed only the records that its line counts:\n"
            ) + data_block("\n".join(cards), nonce)
        if guard is not None:
            # The analyst's question + prior turns carry real identifiers.
            turn_prompt = guard.sanitize_text(turn_prompt)
            # Fully dynamic, so the whole final user string is swept — refuse
            # to call the model rather than egress a sanitize miss.
            guard.check_or_raise(
                turn_prompt, fail_closed=settings.analyst_redaction_fail_closed is True
            )
        # Run the turn, then CLOSE THE GROUNDING LOOP: if the answer asserts
        # per-event facts that appear in neither this turn's tool results nor
        # the seeded evidence, hand the validator's finding back to the agent
        # and let it fix its own answer (cite it or drop it). Bounded by
        # `chat_regrounding_attempts`; the caveat below remains the terminal
        # fallback when the agent will not comply.
        #
        # Why this exists: on 2026-08-05 the chat asserted `auth.success=true`
        # to justify overturning a correct true_positive verdict. The validator
        # flagged exactly that claim — and the answer shipped anyway with a
        # caveat attached. Detecting a fabrication and then publishing it is
        # not a guardrail.
        attempts = max(0, int(getattr(settings, "chat_regrounding_attempts", 1)))
        prompt_for_run = turn_prompt
        reground_used = 0
        # The long part. Bound it with `run_deadline` (NOT `wait_for` around
        # the whole task): on the deadline this raises `TimeoutError` (a normal
        # Exception in 3.11+), so the `except` below runs and writes a terminal
        # error row — instead of `wait_for`'s CancelledError, which is a
        # BaseException that the except never catches and which leaves the row
        # stuck pending forever.
        stage = "run"
        # ``gathered`` is the first run's message log, kept by
        # ``capture_run_messages`` as the run goes. When the deadline cuts the
        # run off, the tool results in it are what the partial answer reads.
        gathered: list[Any] = []
        answered = False
        # The attempt of the answer that the turn stores. A regrounding
        # attempt proposes again, and the answer describes its own cards.
        answer_attempt = 0
        try:
            async with run_deadline(spec.timeout_s):
                with capture_run_messages() as gathered:
                    result = await _run_agent(agent, prompt_for_run)
                answer, meta, tool_evidence, tool_calls = _finish_run(result, guard)
                lost = _LostReads()
                lost.add(result.all_messages())
                lost.put(meta)
                answered = True
                for _ in range(attempts):
                    probe = check_narrative_grounding(
                        answer,
                        seed_context=inputs.seed_context,
                        tool_evidence=tool_evidence,
                        tool_calls=tool_calls,
                    )
                    if probe.grounded or not probe.ungrounded:
                        break
                    correction = regrounding_instruction(probe.ungrounded)
                    if not correction:
                        break
                    if guard is not None:
                        correction = guard.sanitize_text(correction)
                        # The correction quotes the answer's ungrounded
                        # artifacts. It is dynamic text, so sweep it before the
                        # re-run egresses it.
                        guard.check_or_raise(
                            correction, fail_closed=settings.analyst_redaction_fail_closed is True
                        )
                    _LOGGER.info(
                        "chat: regrounding attempt %d for %s — %s",
                        reground_used + 1,
                        spec.label,
                        probe.ungrounded[:5],
                    )
                    prompt_for_run = prompt_for_run + correction
                    attempt = inputs.actions.new_attempt() if inputs.actions is not None else 0
                    result = await _run_agent(agent, prompt_for_run)
                    answer, meta, tool_evidence, tool_calls = _finish_run(result, guard)
                    lost.add(result.all_messages())
                    lost.put(meta)
                    answer_attempt = attempt
                    reground_used += 1
        except (TimeoutError, UsageLimitExceeded) as stop:
            # The wall clock and the usage limit end a run the same way: the
            # tool results so far give a partial answer.
            reason = "limit" if isinstance(stop, UsageLimitExceeded) else "timeout"
            if not answered:
                partial = await _write_partial_answer(
                    settings,
                    spec,
                    guard=guard,
                    gathered=list(gathered),
                    reason=reason,
                    started=started,
                )
                if partial is None:
                    # No tool result to answer from, or the partial pass
                    # failed. The handler below writes the terminal row, with
                    # the tools that ran.
                    raise _TurnTimedOut(_tool_names(list(gathered)), reason=reason) from None
                answer, meta, tool_evidence, tool_calls = partial
            else:
                # A regrounding re-run hit the deadline or the limit. The last
                # answer stands, and the tail below grounds or strips it.
                _LOGGER.warning(
                    "chat: regrounding for %s stopped (%s); keeping the last answer",
                    spec.label,
                    reason,
                )
        if reground_used:
            meta["regrounding_attempts"] = reground_used
            # The analyst never saw the correction. A sentence about it is the
            # grounder's vocabulary in the reply (2026-10-02: "The correction is
            # now properly grounded: ...").
            answer = strip_correction_talk(answer) or answer

        # The answer is produced from here on — what remains is bookkeeping
        # (grounding re-check, ground-or-strip redaction, finalize_meta) and one
        # DB write (spec.finish), not model/tool work. It still gets its OWN
        # wall clock (see _TAIL_TIMEOUT_S) rather than none at all.
        stage = "finalize"
        async with asyncio.timeout(_TAIL_TIMEOUT_S):
            # Layer 2 — narrative grounding (defense-in-depth for the free-text answer).
            # Detect concrete per-event artifacts (hostnames, domains, IPs, JA3, SMB) the
            # answer asserts and verify each is grounded in either a tool result from this
            # turn or the seeded context. The canonical failure is the zero-tool turn that
            # fabricates a host/DNS/SMB story. Ground-or-strip (2026-08-20, the owner's
            # ruling): once the regrounding loop above has exhausted its attempts, an
            # artifact that is STILL ungrounded gets mechanically redacted out of the
            # answer — never shipped under a "verify before acting" caveat naming it.
            grounding = check_narrative_grounding(
                answer,
                seed_context=inputs.seed_context,
                tool_evidence=tool_evidence,
                tool_calls=tool_calls,
            )
            if not grounding.grounded:
                _LOGGER.warning(
                    "chat: ungrounded narrative for %s (tools=%d) — %s",
                    spec.label,
                    len(meta["tools"]),
                    grounding.reason,
                )
                # Each ungrounded artifact leaves with its clause: a list item,
                # else its sentence. No placeholder and no closing line says so
                # (owner, 2026-08-21: ground or strip, never banner; a
                # 2026-10-02 host chat reply still carried both). Tool calls or
                # not, the treatment is identical. The meta keeps the receipts.
                redacted = redact_ungrounded(answer, grounding.ungrounded)
                stripped = list(grounding.ungrounded) if redacted != answer else []
                if stripped:
                    answer = redacted or NOTHING_GROUNDED_REPLY
                meta["narrative_grounding"] = {
                    "grounded": False,
                    "ungrounded": grounding.ungrounded,
                    "stripped": stripped,
                    "reason": grounding.reason,
                }
            else:
                meta["narrative_grounding"] = {"grounded": True}

            # F1: a zero-tool turn must never present tool-call citations it never
            # made ("verified by the tools", `t_enrich_ip(...)`) — that is fabricated
            # evidence to the analyst. Same ground-or-strip policy, applied to the
            # OTHER shape a zero-tool answer can fake: strip the sentence that
            # carries the fabricated citation rather than caveat around it. ALWAYS
            # redact — even when Layer 2 above already fired — because a
            # confabulating zero-tool model routinely produces BOTH shapes in the
            # same breath (an ungrounded artifact AND a fake citation); skipping
            # the redaction here left the citation phrase shipping unredacted
            # while meta claimed it was caught (2026-08-20 review finding). The
            # two detectors' reasons/stripped lists merge rather than clobber
            # each other.
            if not meta["tools"] and _FABRICATED_TOOL_CITATION_RE.search(answer):
                _LOGGER.warning(
                    "chat: fabricated tool citations on a zero-tool turn for %s", spec.label
                )
                prior_grounding = meta.get("narrative_grounding", {})
                answer, fab_stripped = _redact_fabricated_citations(answer)
                answer = answer or NOTHING_GROUNDED_REPLY
                if prior_grounding.get("grounded", True):
                    meta["narrative_grounding"] = {
                        "grounded": False,
                        "reason": "fabricated tool citations on a zero-tool turn",
                        "stripped": fab_stripped,
                    }
                else:
                    prior_reason = prior_grounding.get("reason") or ""
                    merged_reason = (
                        f"{prior_reason}; fabricated tool citations on a zero-tool turn"
                        if prior_reason
                        else "fabricated tool citations on a zero-tool turn"
                    )
                    meta["narrative_grounding"] = {
                        **prior_grounding,
                        "reason": merged_reason,
                        "stripped": [*prior_grounding.get("stripped", []), *fab_stripped],
                    }

            # The console form of the answer: no dash, no ellipsis, no cut id,
            # a console link that works and no bold marker that closes nothing
            # (dogfood 2026-12-15, F12). It runs after the redaction, because
            # a stripped sentence can take the opening half of a bold pair.
            answer = console_prose(answer, tool_evidence, seed=inputs.seed_context or "")
            # The meta of a verdict card comes before the card pass, so the
            # pass counts a verdict card as a card (verify of round 2,
            # v-chat-vc-03). A hunt proposal is a card too (range test of
            # 2026-12-21, CHAT2-08). The hook reads the tool evidence only.
            verdict_card = False
            proposal_card = False
            if inputs.finalize_meta is not None:
                inputs.finalize_meta(meta, tool_evidence, guard)
                verdict_card = meta.get("kind") == "verdict_proposal"
                proposal_card = meta.get("kind") in {"verdict_proposal", "hunt_proposal"}
            if inputs.actions is not None:
                # The cards of the turn: {id, token, by} per proposal row. The
                # serializer gives the token to its author only. Only the
                # attempt of the stored answer keeps its cards.
                await inputs.actions.keep_attempt(answer_attempt)
                inputs.actions.finalize(meta)
                # The text agrees with the cards of the message (F7). A
                # sentence on a request with no card stays (owner decision B).
                answer = align_with_cards(
                    answer,
                    inputs.actions.card_facts(),
                    refused=inputs.actions.unmet_refusal(),
                    proposal_card=proposal_card,
                    refusal=inputs.actions.refusal_line(answer_attempt),
                )
                # A card has no number on screen (round 2 dogfood, chat-C6).
                answer = name_cards(answer, current=inputs.actions.card_ids())
                # No code of a refusal, no internal id and no false wait on
                # Security Onion (recheck of round 2, rc-chat-12 and WALK-05).
                answer = plain_mechanics(answer, [f.action for f in inputs.actions.card_facts()])
            if lead_line:
                answer = f"{lead_line}\n\n{answer}"
                meta["fixed"] = "secret_part"
            if verdict_card:
                # The answer names only a button that the verdict card
                # holds (recheck of round 2, rc-chat-05).
                answer = align_with_verdict(answer, applies=meta.get("validation") == "pass")
            if isinstance(guard, EgressGuard):
                # The label map of this turn, for the next turn of the chat
                # (finding D9). It stays in the local store.
                meta[EGRESS_LABELS_META_KEY] = guard.export_labels()
            if reporter is not None:
                # A progress write that lands after the answer replaces its meta.
                await reporter.settle()
            await spec.finish(content=answer, status="done", meta=meta)
    except _TurnTimedOut as e:
        if e.reason == "limit":
            _LOGGER.warning(
                "chat turn for %s reached the limit of %d tool calls", spec.label, TOOL_CALLS_LIMIT
            )
            await _persist_terminal_error(
                spec,
                limit_text(),
                meta={"tools": e.tools, "limited": True} if e.tools else None,
                reporter=reporter,
            )
            return
        _LOGGER.warning("chat turn timed out for %s after %ss", spec.label, spec.timeout_s)
        await _persist_terminal_error(
            spec,
            timeout_text(spec.timeout_s),
            meta={"tools": e.tools, "timed_out": True} if e.tools else None,
            reporter=reporter,
        )
    except TimeoutError:
        if stage == "finalize":
            # The answer existed; only saving it ran over _TAIL_TIMEOUT_S (e.g.
            # DB contention). Distinct log + message from the agent-run timeout
            # below — "narrower question" would be actively wrong advice here.
            _LOGGER.warning(
                "chat turn tail timed out for %s after %ss (post-answer finalize/persist)",
                spec.label,
                _TAIL_TIMEOUT_S,
            )
            await _persist_terminal_error(
                spec,
                "The assistant wrote the reply and ran out of time saving the reply. "
                "The store was slow. Try again.",
                reporter=reporter,
            )
        else:
            # A timeout outside the agent-run block. Write a user-facing,
            # actionable terminal row so the pending status never gets stuck.
            _LOGGER.warning("chat turn timed out for %s after %ss", spec.label, spec.timeout_s)
            await _persist_terminal_error(spec, timeout_text(spec.timeout_s), reporter=reporter)
    except Exception as e:
        _LOGGER.exception("chat turn failed for %s", spec.label)
        await _persist_terminal_error(spec, failure_text(e, stage=stage), reporter=reporter)


class _TurnTimedOut(Exception):
    """The agent run hit its deadline or its limit, and no partial answer was written."""

    def __init__(self, tools: list[str], *, reason: str = "timeout") -> None:
        super().__init__("chat turn timed out")
        self.tools = tools
        self.reason = reason


async def _run_agent(agent: Any, prompt: str) -> Any:
    """One agent run with the usage limit of a chat turn.

    A test double that is no pydantic-ai Agent runs with its own signature.
    """
    if isinstance(agent, Agent):
        return await agent.run(prompt, usage_limits=UsageLimits(tool_calls_limit=TOOL_CALLS_LIMIT))
    return await agent.run(prompt)


def _seconds(value: float) -> str:
    """300.0 as "300", 0.01 as "0.01"."""
    return f"{value:g}"


def timeout_text(timeout_s: float) -> str:
    """The terminal row of a turn that hit its deadline with no answer."""
    return (
        f"soc-ai stopped after {_seconds(timeout_s)} seconds with no answer. "
        "Ask a narrower question."
    )


def limit_text() -> str:
    """The terminal row of a turn that reached the tool call limit with no answer."""
    return (
        f"soc-ai stopped at the limit of {TOOL_CALLS_LIMIT} tool calls with no answer. "
        "Ask a narrower question."
    )


# The seconds past the limit after which a partial answer states the real
# time of the turn. The thread takes no new message until the answer lands.
PARTIAL_LATE_S = 10


def partial_note(
    timeout_s: float, results: int, *, reason: str = "timeout", elapsed: float | None = None
) -> str:
    """The first line of a partial answer. It says what the answer rests on.

    ``elapsed`` is the real time of the turn in seconds. A partial answer
    that lands :data:`PARTIAL_LATE_S` or more after the limit states it: three
    turns stated 300 seconds and held the thread for more than 420 seconds
    (dogfood 2026-12-15, INJ-9).
    """
    calls = "tool call" if results == 1 else "tool calls"
    late = elapsed is not None and elapsed - timeout_s >= PARTIAL_LATE_S
    if reason == "limit":
        stopped = f"soc-ai stopped the question at the limit of {TOOL_CALLS_LIMIT} tool calls. "
    elif late and elapsed is not None:
        stopped = (
            f"soc-ai stopped the question after {_seconds(timeout_s)} seconds, "
            f"and wrote this answer after {round(elapsed)} seconds. "
        )
    else:
        stopped = f"soc-ai stopped the question after {_seconds(timeout_s)} seconds. "
    return f"{stopped}This answer uses only the results of the {results} {calls} that finished."


# Exception class names that mean "the gateway did not take the call". The
# OpenAI client raises APIConnectionError ("Connection error.") and httpx and
# aiohttp raise their own connect errors. A chat read "The chat turn failed:
# Connection error.. Try again." while the gateway was down (dogfood
# 2026-10-19, H1).
_UNREACHABLE_NAMES = frozenset(
    {
        "APIConnectionError",
        "APITimeoutError",
        "ConnectError",
        "ConnectTimeout",
        "ClientConnectorError",
        "ServerDisconnectedError",
    }
)


def _is_unreachable(exc: BaseException) -> bool:
    """True when the exception, or one it came from, is a connect failure."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ConnectionError) or any(
            cls.__name__ in _UNREACHABLE_NAMES for cls in type(cur).__mro__
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def failure_text(exc: BaseException, *, stage: str) -> str:
    """The terminal row of a turn that failed.

    The agent run calls only the model gateway: every tool catches its own
    grid failure and hands the model a result. A connect failure in that stage
    is the gateway. The detail of any other failure is scrubbed first, because
    a verbose provider error body can echo a credential.
    """
    if stage == "run" and _is_unreachable(exc):
        return "The model did not answer. soc-ai cannot reach the model gateway. Try again later."
    detail = _scrub(str(exc)).strip().rstrip(".").strip()
    if not detail:
        return "The chat turn failed. Try again."
    return f"The chat turn failed. {detail}. Try again."


async def _write_partial_answer(
    settings: Any,
    spec: ChatTurnSpec,
    *,
    guard: Any,
    gathered: list[Any],
    reason: str = "timeout",
    started: float | None = None,
) -> tuple[str, dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]] | None:
    """Answer from the tool results of a run that hit its deadline or its limit.

    Returns (answer, meta, tool_evidence, tool_calls) for the tail, which
    grounds or strips the answer like any other. None when no tool returned a
    result, or when the partial pass fails or runs over
    :data:`PARTIAL_ANSWER_TIMEOUT_S`.

    The pass is a no-tools agent over the replayed message log, the pattern
    of the hunt's partial report (``hunt_runner._synthesize_partial_hunt``).
    With a guard on, the guarded model replaces the learned names of the log. The
    first request can hold a name from before the guard learned it. The answer
    is desanitized after the run.
    """
    results = _tool_returns(gathered)
    if not results:
        return None
    names = _tool_names(gathered)
    if spec.set_progress is not None:
        # Name the step on the panel. The progress write is cosmetic.
        with contextlib.suppress(Exception):
            await spec.set_progress([*names, PARTIAL_ANSWER_STEP])
    user_msg = (
        replay_reasoning_context(gathered) + "Answer the question now from the tool results above."
    )
    try:
        if guard is not None:
            user_msg = guard.sanitize_text(user_msg)
            guard.check_or_raise(
                user_msg, fail_closed=settings.analyst_redaction_fail_closed is True
            )
        synth: Agent[None, str] = Agent(
            guarded_model(
                build_investigator_model(settings), guard, static=[PARTIAL_ANSWER_INSTRUCTIONS]
            ),
            output_type=str,
            instructions=PARTIAL_ANSWER_INSTRUCTIONS,
        )
        async with asyncio.timeout(PARTIAL_ANSWER_TIMEOUT_S):
            result = await synth.run(
                user_msg,
                message_history=repair_dangling_tool_calls(
                    gathered, closure_content=_PARTIAL_CLOSURE_CONTENT
                ),
                usage_limits=UsageLimits(request_limit=2, tool_calls_limit=0),
            )
    except Exception:
        _LOGGER.warning("chat: the partial answer failed for %s", spec.label, exc_info=True)
        return None
    answer = str(result.output or "").strip()
    if not answer:
        return None
    tool_evidence: Any = results
    tool_calls: Any = _tool_call_args(gathered)
    if guard is not None:
        answer = str(guard.desanitize_obj(answer))
        tool_evidence = guard.desanitize_obj(tool_evidence)
        tool_calls = guard.desanitize_obj(tool_calls)
    elapsed = time.monotonic() - started if started is not None else None
    note = partial_note(spec.timeout_s, len(results), reason=reason, elapsed=elapsed)
    answer = f"{note}\n\n{answer}"
    meta: dict[str, Any] = {"tools": names, "partial": True}
    lost = _LostReads()
    lost.add(gathered)
    lost.put(meta)
    href = _last_list_href(gathered, answer)
    if href is not None:
        meta["console_href"] = href
    if reason == "limit":
        meta["limited"] = True
    return answer, meta, tool_evidence, tool_calls


async def _persist_terminal_error(
    spec: ChatTurnSpec,
    content: str,
    *,
    meta: dict[str, Any] | None = None,
    reporter: _ProgressReporter | None = None,
) -> None:
    """Write a terminal ``error`` row, swallowing+logging any secondary error.

    The last line of defense in run_chat_turn's handlers: a failure here can't be
    retried in-band, so it is logged loudly (the row stays pending → the chat
    reaper resolves it on the next sweep / restart). The progress writes of
    ``reporter`` land first, so none of them lands on the terminal row.
    """
    if reporter is not None:
        await reporter.settle()
    try:
        await spec.finish(content=content, status="error", meta=meta)
    except Exception:
        _LOGGER.exception(
            "chat: FAILED to persist error row for msg=%s — pending stuck", spec.row_id
        )


class ChatTaskManager:
    """Tracks in-flight chat-turn tasks to prevent GC collection.

    Shape-agnostic: it holds a strong ref to the runner (asyncio only keeps weak
    ones) and guarantees a still-pending row gets resolved when the task did not
    exit cleanly. Both are properties of running a turn in the background, not of
    any one chat surface, so every shape gets them from here.
    """

    def __init__(self) -> None:
        self._tasks: dict[int, asyncio.Task[None]] = {}
        # Backstop tasks spawned from the (sync) done-callback. Held so the event
        # loop keeps a strong reference until they finish (else they can be GC'd
        # mid-flight); each discards itself on completion.
        self._backstops: set[asyncio.Task[None]] = set()

    def spawn(
        self,
        *,
        row_id: int,
        runner: Coroutine[Any, Any, None],
        backstop: Callable[[], Awaitable[None]],
    ) -> None:
        """Run *runner* in the background, keyed on the pending row it resolves.

        NOTE: the per-turn timeout lives INSIDE the runner (an `asyncio.timeout`
        block around agent.run), NOT here as `asyncio.wait_for(..., timeout=)`.
        `wait_for` enforces the deadline by *cancelling* the coroutine, which
        raises `asyncio.CancelledError` — a `BaseException` on 3.11+, so the
        runner's `except Exception` never runs and the assistant row is left
        stuck `pending` forever.
        """
        task: asyncio.Task[None] = asyncio.create_task(runner)
        self._tasks[row_id] = task
        task.add_done_callback(lambda t: self._on_task_done(row_id, backstop, t))

    def _on_task_done(
        self,
        row_id: int,
        backstop: Callable[[], Awaitable[None]],
        task: asyncio.Task[None],
    ) -> None:
        """Defense-in-depth: clear the registry and, if the task ended via
        cancellation or an exception that escaped the runner (e.g. true shutdown
        cancellation, or the narrow window before the runner's own handler runs),
        resolve a still-``pending`` row to a terminal ``error`` state.

        run_chat_turn already persists a terminal row on success/timeout/exception;
        this callback only fires a backstop write when the task did NOT exit
        cleanly. The backstop write is itself spawned as a task (the callback is
        sync) and best-effort: a still-pending row is the only thing it touches.
        """
        self._tasks.pop(row_id, None)
        if task.cancelled():
            _LOGGER.warning("chat: task for msg=%s was cancelled", row_id)
            self._spawn_backstop(backstop)
            return
        exc = task.exception()
        if exc is not None:
            _LOGGER.error(
                "chat: task for msg=%s ended with an unhandled exception: %r", row_id, exc
            )
            self._spawn_backstop(backstop)

    def _spawn_backstop(self, backstop: Callable[[], Awaitable[None]]) -> None:
        """Spawn the pending-row resolver, holding a strong reference so the
        loop doesn't GC it mid-flight."""
        bt: asyncio.Task[None] = asyncio.ensure_future(backstop())
        self._backstops.add(bt)
        bt.add_done_callback(self._backstops.discard)
