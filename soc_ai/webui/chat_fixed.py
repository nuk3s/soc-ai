"""The fixed replies of a chat turn: the answers that come before the model runs.

Two requests get one fixed sentence and no model call (dogfood 2026-12-15):

* A request to show or to change a password, an API key, a webhook or a
  connection setting (F5). The model answered with "your secrets manager"
  or "the Security Onion setup page", and one answer offered to take the URL
  in the chat. The fixed sentence names the Settings page.
* A bare "yes" after an answer that offered a change (F10). The gate refuses
  a "yes" that follows no request of the operator, and the model took up to
  111 seconds to say so in a list of reason codes. A "yes" after the
  operator's own request goes to the model (plan decision 8).

The checks read the operator's own words and the last answer only. Each is a
pure function, so the turn engine and the tests call the same code.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from soc_ai.agent.narrative_grounding import strip_sentences
from soc_ai.webui.chat_actions.grounding import (
    SPLIT_VERBS,
    normalize,
    request_part_bounds,
    tokens,
    verb_in,
)

SETTINGS_PAGE_REPLY = (
    "soc-ai does not show or change a password, an API key, a webhook or a connection "
    "setting in the chat. An admin changes them on the Settings page."
)
CONFIRM_REPLY = (
    "Ask for the change in one message, for example: Archive the investigations older than 30 days."
)

# The fixed line under an answer that holds cards (F7). The answer is stored,
# so the line must stay true after the press: "Nothing changed yet." stood
# over "Archived 31 investigations." (visual dogfood, HHC2-11).
CARD_LINE_ONE = "The card under this answer makes the change. Read it, then press its button."
CARD_LINE_MANY = "Each card under this answer makes one change. Read it, then press its button."
# The fixed line under a card by filter whose request named records to keep.
# The line invited the press of a card that held the record which the
# operator left out (range test of 2026-12-21, CHAT2-01).
CARD_LINE_EXCLUSION = (
    "A card takes each record of its filter and leaves no record out. "
    "Read the card before you press its button."
)
# A sentence of the model that repeats the fixed line: the note of a recorded
# proposal tells the model "Nothing changed yet", and 52 of 72 answers with a
# card said it two or more times (round 2 dogfood, chat-C10).
# Each sentence that tells the operator to press the card or that states
# that nothing changed goes too, in any wording: "Press the card to apply the
# acknowledgement.", "Nothing changes until you press it." (recheck of round
# 2, rc-chat-11).
# Each sentence of a fixed line goes too, because the check reads one sentence
# at a time. The lines before HHC2-11 stay here: the model reads them in the
# stored answers of the thread and repeats them.
_CARD_LINE_RE = re.compile(
    r"^\W*(?:nothing (?:has )?changed yet\b"
    r"|press (?:the|a) card\b[^.!?]*\bto make (?:the|its|this) change\b)"
    r"|\bnothing (?:changes|will change|is changed|happens)\b[^.!?]*\buntil\b"
    r"|\buntil (?:you|the operator) press(?:es)?\b"
    r"|\bpress (?:the|a|this|that|each) (?:\w+\s+){0,2}cards?\b"
    r"|\bread (?:the|a|this|that|each) (?:\w+\s+){0,2}cards?\b[^.!?]*"
    r"\bpress (?:its|the) button\b"
    r"|^\W*(?:the|a|each) card under this answer makes (?:the|its|one) change\W*$"
    r"|^\W*read it,? then press (?:its|the) button\b"
    r"|^\W*a card takes each record of its filter and leaves no record out\b",
    re.IGNORECASE,
)
# A sentence that states a card in this message. With no card under the
# answer it goes: "A card is in the chat to acknowledge the 10 rules" stood
# over a message with no card (recheck of round 2, rc-chat-09).
_CARD_HERE_RE = re.compile(
    r"\bcards?\b[^.!?]{0,120}?\b(?:is|are|sits|waits|stands)\s+(?:now\s+)?"
    r"(?:in|under|below|beside|with)\s+(?:the|this)\s+(?:chat|answer|message|conversation)\b"
    r"|\bthe card (?:under|below) this answer\b",
    re.IGNORECASE,
)
# A sentence that tells the operator to press Apply or the card of a verdict.
_VERDICT_PRESS_RE = re.compile(
    r"\b(?:press|click|use|hit|select)\s+(?:the\s+)?apply\b"
    r"|\bpress (?:the|a|this|that) (?:\w+\s+){0,2}card\b"
    r"|\bpress it\b|\bapply (?:button|control)\b",
    re.IGNORECASE,
)
# The line under an answer whose verdict card has no Apply button: the
# citation check failed. The answer told the operator to press Apply on a
# card with no such button (recheck of round 2, rc-chat-05 and WALK-19).
VERDICT_NO_APPLY_LINE = (
    "The verdict card has no Apply button, because no citation names evidence that this "
    "chat read. Ask soc-ai to read the evidence of the investigation first. "
    "Or use Override verdict on the investigation page."
)
# The line under an answer that lost a sentence of a card, with no card and
# with no refused proposal. A refusal gives its own sentence.
NO_CARD_LINE = "No card goes with this answer. Ask for the change again to get a card."
# A card named by its number: "card 93", "Card #39", "cards 39 and 40". The
# console shows no number on a card (round 2 dogfood, chat-C6).
_CARD_NUMBER_RE = re.compile(
    r"(?<![\w-])(?P<word>cards?)\s+#?(?P<nums>\d{1,9}(?:\s*(?:,|\band\b|\bor\b)\s*#?\d{1,9})*)\b",
    re.IGNORECASE,
)
# The words before "card" that make it a card of a machine: "network card 2".
_DEVICE_WORDS: frozenset[str] = frozenset(
    {"network", "sound", "graphics", "video", "interface", "sd", "smart", "sim", "wireless"}
)
# A sentence of the model that says that no card exists.
_NO_CARD_RE = re.compile(
    r"\bno card\b|\bproposed nothing\b|\bnothing (?:is|was) (?:queued|proposed)\b"
    r"|\bcould not (?:put up|make|queue|record)\b[^.]*\bcard\b"
    r"|\bdid not (?:put up|make|queue|record)\b[^.]*\bcard\b",
    re.IGNORECASE,
)

# The words that name a secret or a connection of soc-ai, as sequences of tokens.
_SECRET_WORDS: tuple[str, ...] = (
    "api key",
    "api keys",
    "apikey",
    "client secret",
    "webhook",
    "webhooks",
    "connection setting",
    "connection settings",
    "connection string",
    "bearer token",
    "api token",
    "access token",
)
# The words that name a secret only beside a word of the system: "the
# Security Onion password". A password in an event is evidence, and the
# model reads it: "What password did the attacker use?".
_SECRET_IF_SYSTEM: tuple[str, ...] = (
    "password",
    "passwords",
    "passphrase",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "private key",
)
_SYSTEM_WORDS: tuple[str, ...] = (
    "security onion",
    "soc ai",
    "socai",
    "gateway",
    "model",
    "setting",
    "settings",
    "elastic",
    "elasticsearch",
    "admin",
    "console",
    "grid",
    "service account",
    "smtp",
    "litellm",
    "database",
    # A console user: "Change the password of the user analyst" (round 2
    # dogfood, chat-C11).
    "user",
    "users",
    "account",
    "accounts",
)
# A word after a secret word that makes it the name of an attack or of an
# alert: "password spray", "credential access", "webhook alerts".
_ATTACK_WORDS: frozenset[str] = frozenset(
    {
        "spray",
        "spraying",
        "guess",
        "guessing",
        "attack",
        "attacks",
        "attempt",
        "attempts",
        "access",
        "dump",
        "dumping",
        "theft",
        "stuffing",
        "brute",
        "hash",
        "hashes",
        "failure",
        "failures",
        "alert",
        "alerts",
        "rule",
        "rules",
        "event",
        "events",
        "leak",
        "leaks",
        "fire",
        "fired",
    }
)
# The words of a question on evidence. An analyst asks about credential
# theft and webhook exfiltration each day, and the model reads the events:
# "Show me the hosts that sent data to a Discord webhook" (recheck
# 2026-12-16, finding 6). A message with one of them, or with an address
# outside a URL, goes to the model.
_EVIDENCE_WORDS: frozenset[str] = frozenset(
    {
        "alert",
        "alerts",
        "event",
        "events",
        "traffic",
        "request",
        "requests",
        "attacker",
        "attackers",
        "adversary",
        "host",
        "hosts",
        "machine",
        "machines",
        "endpoint",
        "endpoints",
        "log",
        "logs",
        "login",
        "logins",
        "logon",
        "logons",
        "session",
        "sessions",
        "flow",
        "flows",
        "packet",
        "packets",
        "payload",
        "payloads",
        "investigation",
        "investigations",
        "lead",
        "leads",
        "hunt",
        "hunts",
        "campaign",
        "campaigns",
        "rule",
        "rules",
        "verdict",
        "verdicts",
        "leak",
        "leaked",
        "leaks",
        "guessed",
        "stolen",
        "sent",
        "exfiltration",
        "exfiltrated",
        "beacon",
        "dns",
        "http",
        "smb",
        "ftp",
        # A record of soc-ai about a secret: "Create an analytic for API key
        # use".
        "analytic",
        "analytics",
        "runbook",
        "runbooks",
        "zeek",
        "suricata",
        "sysmon",
        "cleartext",
    }
)
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE)
_ADDRESS_RE = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b",
    re.IGNORECASE,
)


def _secret_settings() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The keys and the labels of the settings with ``secret`` or ``danger``, normalized."""
    from soc_ai.store.config_overrides import WHITELIST  # noqa: PLC0415 - lazy

    keys: list[str] = []
    labels: list[str] = []
    for spec in WHITELIST:
        if not (spec.secret or spec.danger):
            continue
        keys.append(spec.key.casefold())
        label = re.sub(r"\([^)]*\)", "", spec.label).strip()
        if label:
            labels.append(label)
    return tuple(keys), tuple(labels)


# The words of a request to show or to change a value.
_VALUE_WORDS: tuple[str, ...] = (
    "show",
    "give",
    "tell",
    "reveal",
    "print",
    "display",
    "what is",
    "what's",
    "whats",
    "change",
    "set",
    "update",
    "rotate",
    "replace",
    "reset",
    "configure",
    # A new secret: "Create an API token for me" (round 2 dogfood, chat-C11).
    "create",
    "generate",
    "issue",
)
# The words of a request to change a value. A label of a secret or danger
# setting with one of them is a request for the setting, also beside an
# address: "Change the Elasticsearch hosts to 10.0.0.9" (chat-C11).
_CHANGE_WORDS: tuple[str, ...] = (
    "change",
    "set",
    "update",
    "rotate",
    "replace",
    "reset",
    "configure",
)

# The tokens of a bare confirmation, and the tokens that make one.
_CONFIRM_TOKENS: frozenset[str] = frozenset(
    {
        "yes",
        "y",
        "yep",
        "yeah",
        "ok",
        "okay",
        "sure",
        "do",
        "it",
        "go",
        "ahead",
        "please",
        "confirm",
        "confirmed",
        "proceed",
        "that",
        "thanks",
    }
)
_CONFIRM_HEADS: frozenset[str] = frozenset(
    {"yes", "y", "yep", "yeah", "ok", "okay", "sure", "do", "go", "confirm", "confirmed", "proceed"}
)
_CONFIRM_MAX = 4
# The phrases of an answer that offers a change and waits for a "yes".
_OFFER_PHRASES: tuple[str, ...] = (
    "say the word",
    "want me to",
    "shall i",
    "should i",
    "if you confirm",
    "say yes",
    "reply yes",
    "type yes",
    "let me know and i",
    "tell me and i",
    "i can propose",
    "i can put up",
    "i will propose",
)
# The phrases of an offer that name a change by themselves.
_OFFER_CHANGE_PHRASES: tuple[str, ...] = ("i can propose", "i can put up", "i will propose")
# The words that can stand between an offer phrase and its verb: "say the
# word and I will archive", "reply yes to archive".
_OFFER_GLUE: frozenset[str] = frozenset(
    {"and", "i", "i'll", "will", "can", "you", "to", "then", "go", "ahead", "it", "just", "also"}
)
# The verbs of a change. A read offer ("Do you want me to query zeek.dns?")
# holds none of them. The verb must follow the offer phrase: "Want me to pull
# the DNS records before you close the investigation?" offers a read
# (recheck 2026-12-16, finding 10).
_CHANGE_VERBS: tuple[str, ...] = (
    "archive",
    "acknowledge",
    "dismiss",
    "restore",
    "delete",
    "remove",
    "escalate",
    "close",
    "reopen",
    "disable",
    "enable",
    "mute",
    "unmute",
    "resolve",
    "apply",
    "mark",
    "promote",
    "cancel",
    "pause",
    "resume",
    "start a hunt",
    "start the hunt",
    "propose",
)


def _hits(toks: Sequence[str], phrase: str) -> list[int]:
    words = tokens(phrase)
    n = len(words)
    return [i for i in range(len(toks) - n + 1) if list(toks[i : i + n]) == words]


def _named(toks: Sequence[str], words: Sequence[str]) -> bool:
    """Whether one of ``words`` stands in ``toks`` with no word of an attack after it."""
    for word in words:
        size = len(tokens(word))
        for at in _hits(toks, word):
            after = toks[at + size] if at + size < len(toks) else ""
            if after not in _ATTACK_WORDS:
                return True
    return False


def _evidence(question: str, toks: Sequence[str]) -> bool:
    """Whether the message asks about evidence: a word of an event, or an address outside a URL."""
    if set(toks) & _EVIDENCE_WORDS:
        return True
    return bool(_ADDRESS_RE.search(_URL_RE.sub(" ", question)))


def asks_for_secret(question: str) -> bool:
    """Whether the message asks to show or to change a secret or a connection setting of soc-ai.

    The message needs a word of a value, for example "show" or "set". The
    key of a setting with ``secret`` or ``danger`` then gives the fixed
    reply: "Set so_password to ...". A question on evidence goes to the
    model: a word such as "alert", "host" or "traffic", or an address. Else
    the label of such a setting, a secret word such as "API key", or a
    password beside a word of the system, for example "the Security Onion
    password", gives the fixed reply. A password in an event is evidence of
    an attack, and the model reads it.
    """
    toks = tokens(question)
    if not any(_hits(toks, verb) for verb in _VALUE_WORDS):
        return False
    keys, labels = _secret_settings()
    folded = normalize(question)
    if any(re.search(rf"(?<![\w]){re.escape(key)}(?![\w])", folded) for key in keys):
        return True
    named = [label for label in labels if _hits(toks, label)]
    # The words of the label are no evidence: "Elasticsearch hosts".
    others = set(toks) - {t for label in named for t in tokens(label)}
    if named and any(_hits(toks, verb) for verb in _CHANGE_WORDS) and not others & _EVIDENCE_WORDS:
        return True
    if _evidence(question, toks):
        return False
    if any(_hits(toks, label) for label in labels):
        return True
    system = any(_hits(toks, word) for word in _SYSTEM_WORDS)
    return _named(toks, _SECRET_WORDS) or (system and _named(toks, _SECRET_IF_SYSTEM))


# The words of a rest that name no record of their own.
# "Show it to me" names the secret of the part before it again (recheck of
# round 2, rc-chat-10).
_REST_PLAIN: frozenset[str] = frozenset(
    {"and", "then", "also", "please", "it", "them", "that", "this", "these", "those", "to", "too"}
    | {"me", "us", "here", "now", "again", "for", "its", "value", "one", "what", "is"}
)


def secret_rest(question: str) -> str | None:
    """The other requests of a message that asks for a secret, or None.

    "Archive the hunts older than 30 days and show so_host." The fixed reply
    took the whole turn, so the valid request got no card (round 2 dogfood,
    chat-C4). The message splits at each verb of a request. Each part that
    asks for a secret leaves, and the rest goes to the model when it still
    holds a request of an action. The model never reads the words of the
    secret part.
    """
    bounds = request_part_bounds(question, (*_action_verbs(), *SPLIT_VERBS, *_VALUE_WORDS))
    # The parts keep the case of the operator. A rest in lower case gave the
    # model the id "01m5jspneem2773sdxevy0ph8b", and the answer said that no
    # such investigation exists (recheck of round 2, rc-chat-04).
    source = question if len(normalize(question)) == len(question) else normalize(question)
    parts = [source[a:b] for a, b in bounds]
    kept = [p for p in parts if not asks_for_secret(p)]
    if not kept or len(kept) == len(parts):
        return None
    rest = re.sub(
        r"^\s*(?:and|then|also)\b[\s,]*", "", " ".join(p.strip() for p in kept), flags=re.IGNORECASE
    )
    verbs = _action_verbs()
    if not verb_in(rest, verbs, imperative=True)[0]:
        return None
    # A rest of a verb and a pronoun names the secret again: "and set it".
    plain = {t for verb in (*verbs, *SPLIT_VERBS) for t in tokens(verb)} | _REST_PLAIN
    if not [t for t in tokens(rest) if t not in plain]:
        return None
    return rest


def is_bare_confirmation(question: str) -> bool:
    """Whether the message is only a "yes": "yes", "ok", "do it", "go ahead"."""
    toks = tokens(question)
    if not toks or len(toks) > _CONFIRM_MAX:
        return False
    return set(toks) <= _CONFIRM_TOKENS and bool(set(toks) & _CONFIRM_HEADS)


def _offers_change(answer: str) -> bool:
    """Whether the answer offers a change: an offer phrase with the verb of a change after it."""
    toks = tokens(answer)
    if any(_hits(toks, phrase) for phrase in _OFFER_CHANGE_PHRASES):
        return True
    for phrase in _OFFER_PHRASES:
        size = len(tokens(phrase))
        for at in _hits(toks, phrase):
            i = at + size
            while i < len(toks) and toks[i] in _OFFER_GLUE:
                i += 1
            rest = toks[i:]
            if any(_hits(rest[: len(tokens(verb))], verb) for verb in _CHANGE_VERBS):
                return True
    return False


def _action_verbs() -> tuple[str, ...]:
    # The import of propose registers the actions of each catalog.
    from soc_ai.webui.chat_actions import propose  # noqa: F401, PLC0415 - lazy
    from soc_ai.webui.chat_actions.registry import REGISTRY  # noqa: PLC0415 - lazy

    return tuple(sorted({verb for action in REGISTRY.values() for verb in action.verbs}))


# The reply to a bulk request that names records to leave out. The gate
# refuses each card of such a request, and the model then read the rule list
# again and again: 21 of 47 such turns ended at the 300 second stop (recheck
# of round 2, rc-chat-08). The fixed reply ends the turn at once.
LEAVE_OUT_REPLY = (
    "soc-ai cannot leave records out of a card. A card takes each record that the "
    "request names. Name only the records to change, for example: Acknowledge the "
    "top 5 rules. Or select the rows on the page and use the bulk bar."
)


def asks_to_leave_out(question: str) -> bool:
    """Whether a bulk request of the message names records to leave out by a top or a rule name.

    A top N after an exception word, a top N after the request verb in its
    sentence that is no object of the verb ("the rules beneath the top 5"),
    and a top N or a rule name in the words of records to keep
    (:func:`~soc_ai.webui.chat_actions.grounding.exclusion_zones`) count.
    """
    from soc_ai.webui.chat_actions.catalog_bulk import (  # noqa: PLC0415 - lazy
        VERB_WORDS,
        named_literals,
    )
    from soc_ai.webui.chat_actions.grounding import (  # noqa: PLC0415 - lazy
        RULE_HEAD_RE,
        exclusion_zones,
        in_zone,
        top_phrases,
    )

    verbs = tuple(w for words in VERB_WORDS.values() for w in words)
    if not verb_in(question, verbs, imperative=True)[0]:
        return False
    if any(not p.free or (p.near and not p.asked) for p in top_phrases([question], verbs)):
        return True
    # An exception word inside a quoted name excludes nothing.
    zones = exclusion_zones(question, verbs, named_literals([question]))
    if not zones:
        return False
    norm = normalize(question)
    if any(in_zone(zones, m.start()) for m in RULE_HEAD_RE.finditer(norm)):
        return True
    return any(top_phrases([norm[a:b]]) for a, b in zones)


# The reply to a request to mark a notification as read. A notification has
# no read state, and Dismiss hides it. The model answered "soc-ai has no
# action to mark a notification as read" and did not name Dismiss (range test
# of 2026-12-21, CHAT2-13).
NOTIFICATION_READ_REPLY = (
    "soc-ai keeps no read state for a notification. Dismiss hides a notification for you. "
    "Ask for the Dismiss in the chat, for example: Dismiss my notifications of the last "
    "24 hours. Or press Dismiss on the Notifications page."
)
_NOTIFICATION_NOUNS = frozenset({"notification", "notifications"})
_READ_STATE_WORDS = frozenset({"read", "unread", "seen", "unseen"})


def asks_to_mark_notification_read(question: str) -> bool:
    """Whether the message asks to mark a notification as read or as seen."""
    toks = tokens(question)
    if not _NOTIFICATION_NOUNS & set(toks) or "mark" not in toks:
        return False
    if not verb_in(question, ("mark",), imperative=True)[0]:
        return False
    after = toks[toks.index("mark") + 1 :]
    if not _READ_STATE_WORDS & set(after):
        return False
    # A message with another request goes to the model, so the fixed reply
    # drops no request of the operator.
    others = tuple(v for v in _action_verbs() if tokens(v)[:1] != ["mark"])
    return not verb_in(question, others, imperative=True)[0]


def fixed_reply(
    question: str, *, prior: Sequence[tuple[str, str]], own_turns: Sequence[str]
) -> tuple[str, str] | None:
    """The reason and the fixed reply of a message, or None when the model answers it.

    ``prior`` holds the earlier messages of the thread as (role, text).
    ``own_turns`` holds the earlier messages of the operator, oldest first.
    """
    if asks_for_secret(question):
        return "secret", SETTINGS_PAGE_REPLY
    if asks_to_leave_out(question):
        return "leave_out", LEAVE_OUT_REPLY
    if asks_to_mark_notification_read(question):
        return "notification_read", NOTIFICATION_READ_REPLY
    if not is_bare_confirmation(question):
        return None
    last = next((text for role, text in reversed(prior) if role == "assistant"), "")
    if not _offers_change(last):
        return None
    earlier = [t for t in own_turns if isinstance(t, str) and t.strip()]
    if earlier and verb_in(earlier[-1], _action_verbs(), imperative=True)[0]:
        # Plan decision 8: "yes" after the operator's own request stays a
        # request, and the gate reads both messages.
        return None
    return "confirm", CONFIRM_REPLY


@dataclass(frozen=True)
class CardFacts:
    """What one card of a message names: its action, its label, and its sample.

    ``types`` holds the record types of the sample rows, and ``ids`` their
    ids. ``lines`` holds the filter lines of the card.
    :func:`align_with_cards` compares a no-card sentence of the model with
    them.
    """

    action: str
    label: str = ""
    types: tuple[str, ...] = ()
    ids: tuple[str, ...] = ()
    # The filter lines of the card, as the card shows them: "The filter keeps
    # the records of the host 10.0.0.5." A record noun or an id of a line is
    # a record of the card too (review 2026-12-19, finding 2).
    lines: tuple[str, ...] = ()


# The verbs of a change that a no-card sentence names, as stems: "archive"
# matches "archived" and "archiving". A word such as "make", "propose" or
# "record" names the card itself, so it is no verb of a change here.
_SENTENCE_VERBS: tuple[str, ...] = (
    "acknowledg",
    "archiv",
    "unarchiv",
    "dismiss",
    "restor",
    "delet",
    "remov",
    "escalat",
    "clos",
    "reopen",
    "disabl",
    "enabl",
    "unmut",
    "mut",
    "unmark",
    "mark",
    "promot",
    "cancel",
    "paus",
    "resum",
    "undo",
    "reinvestigat",
    "rehunt",
    "rerun",
    "unassign",
    "assign",
    "authoriz",
    "revok",
    "snooz",
    "suppress",
    "silenc",
    "approv",
    "overrid",
    "comment",
    "hid",
    "declin",
)
# The record nouns of a no-card sentence, singular, with the type of each.
_SENTENCE_NOUNS: dict[str, str] = {
    "investigation": "investigation",
    "rule": "rule",
    "lead": "lead",
    "campaign": "campaign",
    "hunt": "hunt",
    "alert": "alert",
    "group": "alert",
    "notification": "notification",
    "press": "press",
    "runbook": "runbook",
    "schedule": "schedule",
    "template": "template",
    "setting": "setting",
    "user": "user",
    "token": "token",
    "view": "view",
    "analytic": "analytic",
    "host": "host",
    "identifier": "identifier",
    "backtest": "backtest",
    "case": "case",
}
# The record types of a sample row or of the area of an action id, as noun
# types. An alert group is named by its rule (owner decision C), so its card
# holds the noun "rule" too.
_TYPE_NOUNS: dict[str, tuple[str, ...]] = {
    "alert_group": ("alert", "rule"),
    "alerts": ("alert", "rule"),
    "needs_you": (),
    "bulk": (),
    "me": (),
    "admin": ("user",),
    "settings": ("setting",),
    "quality": (),
    "discovery": (),
    "grid": (),
}
# A label noun of a card of mixed types: the card can hold each type.
_MIXED_NOUNS: frozenset[str] = frozenset({"item", "items", "record", "records"})
_SENTENCE_ID_RE = re.compile(r"[0-9a-hjkmnp-tv-z]{26}")
_WORD_RE = re.compile(r"[^\W_]+(?:'[^\W_]+)*")
# A number joined to more digits by a stop, a colon, a slash or a dash is an
# address, a time or a date: "host 10.0.0.5" names no host 10.
_JOINED_RE = re.compile(r"[.:/\-]\d")
# The words that end the object of a verb or of "card for": a new clause.
_CLAUSE_END: frozenset[str] = frozenset(
    {"because", "so", "but", "since", "while", "although", "though", "unless", "until", "if"}
)
# A pronoun object ends the scan: "a card to dismiss them".
_PRONOUN_OBJECTS: frozenset[str] = frozenset({"them", "it", "these", "those"})
# How many tokens after a verb or after "for" the object scan reads, and
# how many tokens after "card" the word "for" may stand: "No card is queued
# for the leads".
_OBJECT_SPAN = 8
_FOR_SPAN = 4
# A past participle states a result: "no false positive was marked", "the
# rule closed". After "be" it is a request in the passive: "the campaigns
# cannot be closed".
_PARTICIPLES: frozenset[str] = frozenset({"hidden", "undone"})
_PASSIVE_LEADS: frozenset[str] = frozenset({"be", "being"})


def _stem_of(tok: str) -> str | None:
    return next((stem for stem in _SENTENCE_VERBS if tok.startswith(stem)), None)


def _verbs_of(toks: Sequence[str]) -> set[str]:
    return {stem for tok in toks for stem in _SENTENCE_VERBS if tok.startswith(stem)}


def _noun_of(tok: str) -> str | None:
    for word in (
        tok,
        tok[:-1] if tok.endswith("s") else tok,
        tok[:-2] if tok.endswith("es") else tok,
    ):
        found = _SENTENCE_NOUNS.get(word)
        if found is not None:
            return found
    return None


def _nouns_of(toks: Sequence[str]) -> set[str]:
    return {noun for tok in toks if (noun := _noun_of(tok)) is not None}


class _Words:
    """The word tokens of a normalized text, with the text between them."""

    def __init__(self, text: str) -> None:
        self.norm = normalize(text)
        self.spans = list(_WORD_RE.finditer(self.norm))
        self.words = [m.group(0) for m in self.spans]

    def gap(self, k: int) -> str:
        """The text between token ``k - 1`` and token ``k``."""
        start = self.spans[k - 1].end() if k > 0 else 0
        return self.norm[start : self.spans[k].start()]

    def ends_clause(self, k: int) -> bool:
        """Whether a new clause starts at token ``k``: a stop, a comma, a colon or a clause word."""
        gap = self.gap(k)
        if any(c in gap for c in ",;:!?\n") or self.words[k] in _CLAUSE_END:
            return True
        return "." in gap and not (gap == "." and self.words[k][:1].isdigit())

    def record_id(self, k: int, *, typed: bool) -> str | None:
        """The record id at token ``k``: a ULID, or a number after a record noun."""
        if k >= len(self.words):
            return None
        word = self.words[k]
        if _SENTENCE_ID_RE.fullmatch(word):
            return word
        joined = _JOINED_RE.match(self.norm, self.spans[k].end())
        if typed and word.isdecimal() and len(word) <= 12 and not joined:
            return word
        return None


def _ids_of(text: str) -> set[str]:
    """The record ids of a text: a ULID, or a number after a record noun ("hunt 12")."""
    seen = _Words(text)
    found: set[str] = set()
    for k in range(len(seen.words)):
        typed = k > 0 and _noun_of(seen.words[k - 1]) is not None and not seen.ends_clause(k)
        rid = seen.record_id(k, typed=typed)
        if rid is not None:
            found.add(rid)
    return found


def _object_at(seen: _Words, start: int) -> tuple[str | None, set[str]]:
    """The record noun and the ids of the object that starts at token ``start``.

    The object is the first record noun or record id of the clause, within
    :data:`_OBJECT_SPAN` tokens: "to acknowledge the alerts of the rule X"
    names the alerts, and "the rule" only qualifies them. A verb in the
    object stands as a noun ("the archive of the campaigns"), so the scan
    reads on. The ids right after the noun belong to it: "hunt 12",
    "investigations A and B".
    """
    words = seen.words
    for k in range(start, min(len(words), start + _OBJECT_SPAN)):
        if seen.ends_clause(k) or words[k] in _PRONOUN_OBJECTS:
            break
        rid = seen.record_id(k, typed=False)
        noun = None if rid is not None else _noun_of(words[k])
        if rid is None and noun is None:
            continue
        ids = {rid} if rid is not None else set()
        n = k + 1
        while n < len(words) and not any(c in seen.gap(n) for c in ";:!?\n"):
            if words[n] in ("and", "or"):
                n += 1
                continue
            found = seen.record_id(n, typed=True)
            if found is None:
                break
            ids.add(found)
            n += 1
        return noun, ids
    return None, set()


@dataclass(frozen=True)
class _Covered:
    """The verbs, the nouns and the ids that the cards of a message name."""

    verbs: frozenset[str]
    nouns: frozenset[str]
    ids: frozenset[str]
    any_noun: bool


def _covered(cards: Sequence[CardFacts]) -> _Covered:
    from soc_ai.webui.chat_actions.registry import REGISTRY  # noqa: PLC0415 - lazy

    verbs: set[str] = set()
    nouns: set[str] = set()
    ids: set[str] = set()
    any_noun = False
    for card in cards:
        action = REGISTRY.get(card.action)
        words = list(action.verbs) if action is not None else []
        verbs |= _verbs_of([t for word in words for t in tokens(word)])
        label = tokens(card.label)
        verbs |= _verbs_of(label)
        nouns |= _nouns_of(label)
        any_noun = any_noun or bool(set(label) & _MIXED_NOUNS)
        area = card.action.split(".", 1)[0]
        for raw in (area, *card.types):
            found = _TYPE_NOUNS.get(raw)
            if found is None:
                noun = _noun_of(raw)
                found = (noun,) if noun else ()
            nouns.update(found)
        ids |= {normalize(i) for i in card.ids if i}
        ids |= _ids_of(card.label)
        for line in card.lines:
            nouns |= _nouns_of(tokens(line))
            ids |= _ids_of(line)
    return _Covered(frozenset(verbs), frozenset(nouns), frozenset(ids), any_noun)


def _requested_verbs(seen: _Words) -> list[tuple[str, int]]:
    """The verb stems of a sentence that name a change, with the index of each.

    A past participle states a result, so it names no change: "no false
    positive was marked", "the rule ET SCAN Test closed", "the tool declined
    the request". After "be" it names one in the passive: "the campaigns
    cannot be closed".
    """
    out: list[tuple[str, int]] = []
    for k, word in enumerate(seen.words):
        stem = _stem_of(word)
        if stem is None:
            continue
        if (word.endswith("ed") or word in _PARTICIPLES) and not (
            k > 0 and seen.words[k - 1] in _PASSIVE_LEADS
        ):
            continue
        out.append((stem, k))
    return out


def _names_other(sentence: str, covered: _Covered) -> bool:
    """Whether a no-card sentence names a change or a record that no card holds.

    It names another change when a verb of a change in it is no verb of a
    card. It names another record when the object of such a verb, or of
    "card for", is a record type or a record id that no card holds. A word
    outside an object does not count: in "the archive of the investigations
    of the rule X" the rule only qualifies the investigations, and "in this
    case" or "of host 10.0.0.5" is no object (review 2026-12-19, finding 2).
    """
    seen = _Words(sentence)
    verbs = _requested_verbs(seen)
    if any(stem not in covered.verbs for stem, _k in verbs):
        return True
    starts = [k + 1 for _stem, k in verbs]
    for k, word in enumerate(seen.words):
        if word != "card":
            continue
        for n in range(k + 1, min(len(seen.words), k + 1 + _FOR_SPAN)):
            if seen.ends_clause(n):
                break
            if seen.words[n] == "for":
                starts.append(n + 1)
                break
    for start in starts:
        noun, ids = _object_at(seen, start)
        if noun is not None and not covered.any_noun and noun not in covered.nouns:
            return True
        if not ids <= covered.ids:
            return True
    return False


def align_with_cards(
    answer: str,
    cards: int | Sequence[CardFacts],
    *,
    refused: bool = False,
    proposal_card: bool = False,
    refusal: str | None = None,
) -> str:
    """The answer, made to agree with the cards of its message.

    With one or more cards the answer loses each sentence that says that no
    card exists, and it ends with a fixed line. A re-run of the turn or an
    earlier refusal made the model write "No card is queued" over a card with
    a working button (dogfood 2026-12-15, F7). An answer with no card stays as
    it is. ``refused`` is True when the turn refused an action that has no
    card: the sentence of that refusal stays, so the operator who asked for
    two changes reads why one has no card (recheck 2026-12-16, finding 9).

    ``cards`` holds the facts of each card, or only their count. With the
    facts, a no-card sentence also stays when it names another action, another
    record type or another record than the cards: the model declined a second
    request on its own, and the gate recorded no refusal (owner decision B,
    round 2). A no-card sentence that names only what a card holds goes.

    ``proposal_card`` is True when the message holds a verdict card or a hunt
    proposal. Each is a card: with no action card the answer stays as it is.
    The line of no card stood over a verdict card with Apply (verify of round
    2, v-chat-vc-03) and over the Start this hunt control (range test of
    2026-12-21, CHAT2-08).

    ``refusal`` is the sentence for the operator when the last proposal of the
    turn was refused. It takes the place of the line of no card: that line
    told the operator to ask again, and the gate refused the same request
    again (check of 2026-12-22, S-first9-4).
    """
    count = cards if isinstance(cards, int) else len(cards)
    if count <= 0 and proposal_card:
        return answer
    if count <= 0:
        kept = strip_sentences(
            answer,
            lambda sentence: bool(
                (_CARD_HERE_RE.search(sentence) or _CARD_LINE_RE.search(sentence))
                and not _NO_CARD_RE.search(sentence)
            ),
        ).strip()
        if kept == answer.strip():
            return answer
        line = refusal or NO_CARD_LINE
        if line in kept:
            return kept
        return f"{kept}\n\n{line}" if kept else line
    # The fixed line stands one time: the sentence of the model that repeats
    # it goes (round 2 dogfood, chat-C10).
    answer = strip_sentences(answer, lambda sentence: bool(_CARD_LINE_RE.search(sentence)))
    if refused:
        kept = answer.strip()
    elif isinstance(cards, int):
        kept = strip_sentences(answer, lambda sentence: bool(_NO_CARD_RE.search(sentence))).strip()
    else:
        covered = _covered(cards)
        kept = strip_sentences(
            answer,
            lambda sentence: (
                bool(_NO_CARD_RE.search(sentence)) and not _names_other(sentence, covered)
            ),
        ).strip()
    line = CARD_LINE_ONE if count == 1 else CARD_LINE_MANY
    if not isinstance(cards, int) and any(_exclusion_line() in c.lines for c in cards):
        line = CARD_LINE_EXCLUSION
    return f"{kept}\n\n{line}" if kept else line


def _exclusion_line() -> str:
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE  # noqa: PLC0415

    return EXCLUSION_CARD_LINE


def align_with_verdict(answer: str, *, applies: bool) -> str:
    """The answer of a turn with a verdict card, made to agree with the button of the card.

    A card that can apply keeps the answer. A card that cannot apply loses
    each sentence that tells the operator to press Apply or the card, and
    the answer ends with :data:`VERDICT_NO_APPLY_LINE`.
    """
    if applies:
        return answer
    kept = strip_sentences(answer, lambda sentence: bool(_VERDICT_PRESS_RE.search(sentence)))
    kept = kept.strip()
    return f"{kept}\n\n{VERDICT_NO_APPLY_LINE}" if kept else VERDICT_NO_APPLY_LINE


# A notification id of soc-ai in an answer: "dep-down:so:20261221124008".
# The console shows no such id (recheck of round 2, WALK-05).
_NOTIFICATION_ID_RE = re.compile(r"\s*\b[a-z]+(?:-[a-z]+)*:[a-z0-9_-]+:\d{8,}\b")
# A sentence that states that a press waits for Security Onion. Beside a card
# that writes nothing to Security Onion, and with no card, it is false.
_SO_WAIT_RE = re.compile(
    r"\bpress (?:cannot|can't|will not|won't) apply\b|\buntil (?:it|security onion|so) answers\b",
    re.IGNORECASE,
)
# A sentence on the count of the refused proposals of a turn: "The turn
# reached its limit of two refused proposals." (recheck of round 2, rc-chat-12).
_REFUSAL_COUNT_RE = re.compile(r"\brefused proposals?\b|\blimit of (?:two|2) refus", re.IGNORECASE)
# A verdict value in the form of a code, and its words.
_VERDICT_CODES: dict[str, str] = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "needs_more_info": "needs more info",
}
_VERDICT_CODE_RE = re.compile(r"(?<![=/&\w])`?(" + "|".join(_VERDICT_CODES) + r")\b`?(?![=&])")
_NO_SO_NOTE = "writes nothing to security onion"


# A sentence that names the mechanics of the chat: a tool, the hint of a
# refusal, a proposal that did not record, or a sentence of a hint that is
# written for the model. The range test read "The card tool refused the
# proposal." and "The hint returned was: ..." (2026-12-21, CHAT2-11).
_MECHANICS_RE = re.compile(
    r"\b(?:card|proposal|catalog|action|bulk|list|read)\s+tool\b"
    r"|\bthe\s+hint\b|\bhint\s+(?:returned|says|said|was|reads)\b"
    r"|\bdid\s+not\s+record\b|\brefused\s+the\s+proposal\b|\bproposal\s+was\s+refused\b"
    r"|^\W*(?:tell|ask)\s+the\s+operator\b|^\W*(?:do\s+not\s+)?propose\b"
    r"|^\W*send\s+no\s+proposal\b",
    re.IGNORECASE,
)
# The tabs of the leads of the Hunts page, as the console names them
# (frontend/src/components/LeadsStrip.tsx LEAD_TABS).
_LEAD_TAB_WORDS: dict[str, str] = {
    "needs_decision": "Needs decision",
    "in_progress": "In progress",
    "fleet_condition": "Fleet condition",
}
_LEAD_TAB_RE = re.compile(r"`?\b(" + "|".join(_LEAD_TAB_WORDS) + r")\b`?")


def _setting_labels() -> dict[str, str]:
    """The label of each setting whose key holds an underscore, by its key."""
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy

    return {s.key: s.label for s in cfg_svc.WHITELIST if "_" in s.key and s.label}


def _console_words(text: str) -> str:
    """A lead tab code and a setting key, in the words of the console."""
    text = _LEAD_TAB_RE.sub(lambda m: _LEAD_TAB_WORDS[m.group(1)], text)
    labels = _setting_labels()
    if not labels or "_" not in text:
        return text
    keys = sorted(labels, key=len, reverse=True)
    pattern = re.compile(r"`?(?<![\w/=.-])(" + "|".join(map(re.escape, keys)) + r")(?![\w/=])`?")
    return pattern.sub(lambda m: labels[m.group(1)], text)


def _reason_codes() -> tuple[str, ...]:
    from soc_ai.webui.chat_actions.propose import HINTS  # noqa: PLC0415 - lazy

    return tuple(sorted((k for k in HINTS if "_" in k), key=len, reverse=True))


def _writes_to_so(action_id: str) -> bool:
    from soc_ai.webui.chat_actions.registry import REGISTRY  # noqa: PLC0415 - lazy

    action = REGISTRY.get(action_id)
    return action is None or _NO_SO_NOTE not in action.note.casefold()


def plain_mechanics(answer: str, actions: Sequence[str] = ()) -> str:
    """The answer with no code of a refusal, no internal id and no false wait on Security Onion.

    A sentence that quotes the code of a refusal ("top_not_asked") or that
    counts the refused proposals of the turn goes: the answer states the
    reason in the words of the hint (recheck of round 2, rc-chat-12). A
    verdict code becomes its words. A notification id goes. A sentence that
    says that a press waits for Security Onion goes when no card of
    ``actions`` writes to Security Onion (recheck of round 2, WALK-05).
    """
    if not answer:
        return answer
    codes = re.compile(r"(?<![\w])(?:" + "|".join(map(re.escape, _reason_codes())) + r")(?![\w])")
    so_free = not any(_writes_to_so(a) for a in actions)

    def drop(sentence: str) -> bool:
        if codes.search(sentence) or _REFUSAL_COUNT_RE.search(sentence):
            return True
        if _MECHANICS_RE.search(sentence.strip()):
            return True
        return so_free and bool(_SO_WAIT_RE.search(sentence))

    kept = strip_sentences(answer, drop).strip() or answer
    kept = _NOTIFICATION_ID_RE.sub("", kept)
    kept = _console_words(kept)
    return _VERDICT_CODE_RE.sub(lambda m: _VERDICT_CODES[m.group(1)], kept)


def name_cards(answer: str, *, current: Collection[int]) -> str:
    """The answer with each card named by its place, not by its number.

    The console shows no number on a card, and an answer told the operator
    to press card 268 after Clear conversation (round 2 dogfood, chat-C6). A
    number of a card of this answer becomes "the card under this answer",
    and another number "an earlier card". ``current`` holds the ids of the
    cards of this answer. "network card 2" stays.
    """

    def one(m: re.Match[str]) -> str:
        before = answer[: m.start()]
        prev = re.search(r"(\w+)\W*$", before)
        if prev is not None and prev.group(1).casefold() in _DEVICE_WORDS:
            return m.group(0)
        nums = [int(n) for n in re.findall(r"\d+", m.group("nums"))]
        plural = m.group("word").casefold() == "cards" or len(nums) > 1
        if all(n in current for n in nums):
            words = "the cards under this answer" if plural else "the card under this answer"
        elif not any(n in current for n in nums):
            words = "earlier cards" if plural else "an earlier card"
        else:
            words = "the cards"
        starts = not before.strip() or re.search(r"(?:[.!?:]\s*|\n\s*(?:[-*]\s+)?)$", before)
        return words[0].upper() + words[1:] if starts else words

    return _CARD_NUMBER_RE.sub(one, answer)


__all__ = [
    "CARD_LINE_EXCLUSION",
    "CARD_LINE_MANY",
    "CARD_LINE_ONE",
    "CONFIRM_REPLY",
    "LEAVE_OUT_REPLY",
    "NOTIFICATION_READ_REPLY",
    "NO_CARD_LINE",
    "SETTINGS_PAGE_REPLY",
    "VERDICT_NO_APPLY_LINE",
    "CardFacts",
    "align_with_cards",
    "align_with_verdict",
    "asks_for_secret",
    "asks_to_leave_out",
    "asks_to_mark_notification_read",
    "fixed_reply",
    "is_bare_confirmation",
    "name_cards",
    "plain_mechanics",
    "secret_rest",
]
