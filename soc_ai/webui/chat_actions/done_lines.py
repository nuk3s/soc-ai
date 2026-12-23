"""The sentence after a press that writes only the store: what the store holds now.

The result line of each such card read "The change is done." and no more,
so the operator could not see the value that the press wrote (range test of
2026-12-21, CHAT2-10). Each function here reads the frozen parameters of
the card and its sample rows, and states the value in one sentence. An
action with no function keeps the line "The change is done." alone.

A value that is too long for one line is not cut: the sentence then names
the record only. The console never cuts a sentence.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

# The longest value that a sentence states as it is.
_VALUE_MAX = 80

# The words of each type of internal identifier.
_IDENTIFIER_WORDS: dict[str, str] = {
    "suffix": "domain suffix",
    "host": "host",
    "cidr": "address range",
}

DoneLine = Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], "str | None"]


def _short(value: Any) -> str | None:
    text = str(value if value is not None else "").strip()
    if not text or len(text) > _VALUE_MAX or "\n" in text:
        return None
    return text


def _setting_label(params: Mapping[str, Any]) -> str | None:
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.catalog_admin import setting_key_of  # noqa: PLC0415 - lazy

    key = setting_key_of(str(params.get("setting") or ""))
    spec = cfg_svc.WHITELIST_BY_KEY.get(key)
    if spec is None:
        return None
    return spec.label or spec.key


def _setting_set(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
    label = _setting_label(params)
    if label is None:
        return None
    value = _short(params.get("value"))
    if value is None:
        return f"The setting {label} now holds the new value."
    return f"The setting {label} now holds the value {value}."


def _setting_clear(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
    label = _setting_label(params)
    return None if label is None else f"The setting {label} now uses its default value."


def _every(minutes: Any) -> str | None:
    from soc_ai.webui.chat_actions.catalog_common import every_words  # noqa: PLC0415 - lazy

    if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes <= 0:
        return None
    return every_words(minutes).lower()


def _schedule_id(params: Mapping[str, Any]) -> str | None:
    sid = params.get("schedule_id")
    return None if sid in (None, "") else str(sid)


def _schedule_update(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
    sid = _schedule_id(params)
    if sid is None:
        return None
    parts: list[str] = []
    every = _every(params.get("interval_minutes"))
    if every is not None:
        parts.append(f"Schedule {sid} now runs {every}.")
    if str(params.get("objective") or "").strip():
        parts.append(f"Schedule {sid} now holds the new objective.")
    return " ".join(parts) or None


def _schedule_create(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
    every = _every(params.get("interval_minutes"))
    if every is None:
        return None
    if params.get("paused") is True:
        return f"The new schedule runs {every} after a resume. It is paused now."
    return f"The new schedule runs {every}."


def _schedule_word(template: str) -> DoneLine:
    def line(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
        sid = _schedule_id(params)
        return None if sid is None else template.format(sid=sid)

    return line


def _identifier_add(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
    value = _short(params.get("value"))
    words = _IDENTIFIER_WORDS.get(str(params.get("identifier_type") or ""))
    if value is None or words is None:
        return None
    return f"soc-ai now reads the {words} {value} as internal."


def _identifier_word(template: str) -> DoneLine:
    def line(params: Mapping[str, Any], _sample: Sequence[Mapping[str, Any]]) -> str | None:
        value = _short(params.get("value"))
        return None if value is None else template.format(value=value)

    return line


DONE_LINES: dict[str, DoneLine] = {
    "settings.set": _setting_set,
    "settings.clear": _setting_clear,
    "hunt.update_schedule": _schedule_update,
    "hunt.create_schedule": _schedule_create,
    "hunt.delete_schedule": _schedule_word("soc-ai deleted schedule {sid}."),
    "hunt.pause_schedule": _schedule_word("Schedule {sid} is paused now."),
    "hunt.resume_schedule": _schedule_word("Schedule {sid} runs again now."),
    "identifier.add": _identifier_add,
    "identifier.deactivate": _identifier_word("soc-ai no longer reads {value} as internal."),
    "identifier.activate": _identifier_word("soc-ai now reads {value} as internal again."),
    "identifier.dismiss": _identifier_word("The discovery scan does not offer {value} again."),
    "identifier.delete": _identifier_word("soc-ai deleted the internal identifier {value}."),
}


def done_line(
    action_id: str, params: Mapping[str, Any], sample: Sequence[Mapping[str, Any]]
) -> str | None:
    """The sentence of what the store holds after the press of ``action_id``, or None."""
    fn = DONE_LINES.get(action_id)
    if fn is None:
        return None
    try:
        return fn(params, sample)
    except Exception:  # a sentence that cannot be made leaves the plain line
        return None


__all__ = ["DONE_LINES", "done_line"]
