"""Load the threat feeds again with no restart.

The app loads the threat feeds once at start (``soc_ai.main``). The daily
``soc-ai blocklists refresh`` job writes new files, and before this module the
app kept the set of the start until the next restart. A week later each miss
read ``stale_feed``, and a new indicator never matched.

:class:`FeedReloader` checks the feed files and the feed settings once a
minute. When a file or a setting changed, it builds a new
:class:`~soc_ai.enrichment.blocklists.BlocklistDB` in a worker thread, and
then replaces ``state.enrichment`` in one assignment. A reader takes
``state.enrichment`` once (``soc_ai.api.deps.ctx_from_state``), so it holds the
old set or the new set and never a part of one.

The same refresh job writes the cloud prefixes, so the watch checks their
files too and builds a new :class:`~soc_ai.enrichment.cloud_tags.CloudPrefixDB`
in the same swap. A part whose files did not change keeps its object.

A reload reads local files only. It fetches nothing: the files come from the
refresh job, and a feed that ``blocklist_sources`` does not name stays off.

A feed whose new file is empty or absent drops out of the new set, as at a
restart. An empty seed list is a legal state, so it must not hold back the
other feeds.

Each load records the configured feeds that are not in the set, with the
cause (:func:`feeds_not_loaded`). The doctor and the Data sources panel read
that record, so neither one calls such a feed fresh, also after a restart.

A failed reload keeps the old set. A reload fails in two ways:

* A feed of the old set that is still configured has a new file that does
  not parse. The same files fail the same way, so the reloader does not try
  them again. The next change of a file or a setting tries again.
* The build raises, or a feed of the old set cannot read its file. The cause
  is outside the files, so the reloader tries the same files again after
  :data:`FEED_RETRY_SECONDS`. A change of a file tries again at once.

The reloader logs one warning for each distinct reason.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import _FEED_FILES, BlocklistDB
from soc_ai.enrichment.cloud_tags import CloudPrefixDB

_LOGGER = logging.getLogger(__name__)

FEED_WATCH_SECONDS = 60
"""How often the app checks the feed files and the feed settings for a change."""

FEED_RETRY_SECONDS = 600
"""How long the reloader waits before it tries the same files again.

The wait applies after a failure whose cause is outside the files: the build
raised, or a file could not be read.
"""

_CLOUD_FILES = ("aws.json", "gcp.json", "azure.json", "cloudflare.json")
"""The files that ``CloudPrefixDB.from_dir`` reads."""

_RETRY_ERRORS = (OSError, MemoryError)
"""Errors of a feed loader whose cause is outside the file."""

FEED_LOAD_FILE = "feeds_loaded.json"
"""The file in ``soc_ai_data_dir`` that holds the last :class:`FeedLoad`.

The CLI doctor runs in another process. It reads this file to state when the
app loaded the feeds and how many entries each feed holds.
"""

UNPARSED = "unparsed"
UNREAD = "unread"
EMPTY = "empty"
NO_LICENSE = "no_license"
PENDING = "pending"
HELD = "held"

_NOT_LOADED_WORDS: dict[str, str] = {
    UNPARSED: "because its file does not parse",
    UNREAD: "because soc-ai cannot read its file",
    EMPTY: "because its file holds no entry that soc-ai can use",
    NO_LICENSE: "because SPAMHAUS_LICENSE_ACKNOWLEDGED is not true",
    PENDING: "because the last load did not read its file",
    HELD: "because the failed reload holds it back",
}

FeedSignature = tuple[Any, ...]


@dataclass(frozen=True)
class FeedLoad:
    """The facts of the last feed load of this process."""

    loaded_at: datetime
    """When the set that the app uses now was loaded."""
    counts: dict[str, int] = field(default_factory=dict)
    """The entries of each loaded feed, by feed id, in load order."""
    skipped: dict[str, int] = field(default_factory=dict)
    """The entries that soc-ai cannot use, by feed id. A feed with none is absent."""
    failed_at: datetime | None = None
    """When the last reload failed, if it failed after ``loaded_at``."""
    failure: str | None = None
    """Why the last reload failed, in one operator sentence."""
    not_loaded: dict[str, str] = field(default_factory=dict)
    """The configured feeds that the set does not hold, with the cause of each."""
    retries: bool = False
    """The cause of the failure is outside the files, so soc-ai tries them again."""

    def to_json(self) -> dict[str, Any]:
        return {
            "loaded_at": self.loaded_at.isoformat(),
            "counts": dict(self.counts),
            "skipped": dict(self.skipped),
            "failed_at": self.failed_at.isoformat() if self.failed_at else None,
            "failure": self.failure,
            "not_loaded": dict(self.not_loaded),
            "retries": self.retries,
        }

    @classmethod
    def from_json(cls, raw: Any) -> FeedLoad | None:
        """The record of ``raw``, or ``None`` when ``raw`` is not a record."""
        if not isinstance(raw, dict):
            return None
        try:
            loaded_at = datetime.fromisoformat(str(raw["loaded_at"]))
            counts_raw = raw.get("counts") or {}
            counts = {str(k): int(v) for k, v in counts_raw.items()}
            failed_raw = raw.get("failed_at")
            failed_at = datetime.fromisoformat(str(failed_raw)) if failed_raw else None
            # A record of an older version has no ``skipped``, no ``not_loaded``
            # and no ``retries``.
            skipped = {str(k): int(v) for k, v in (raw.get("skipped") or {}).items()}
            not_loaded = {str(k): str(v) for k, v in (raw.get("not_loaded") or {}).items()}
        except (KeyError, TypeError, ValueError, AttributeError):
            return None
        failure = raw.get("failure")
        return cls(
            loaded_at=loaded_at,
            counts=counts,
            skipped=skipped,
            failed_at=failed_at,
            failure=str(failure) if failure else None,
            not_loaded=not_loaded,
            retries=raw.get("retries") is True,
        )


def load_record_path(settings: Settings) -> Path:
    return Path(settings.soc_ai_data_dir) / FEED_LOAD_FILE


def write_load_record(settings: Settings, load: FeedLoad) -> None:
    """Write ``load`` for the CLI doctor. A failed write is logged and ignored."""
    path = load_record_path(settings)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(load.to_json()), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        _LOGGER.debug("threat feeds: cannot write %s: %s", path, exc)
        with contextlib.suppress(OSError):
            tmp.unlink()


def read_load_record(settings: Settings) -> FeedLoad | None:
    """The last feed load that the app recorded, or ``None``."""
    try:
        raw = json.loads(load_record_path(settings).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return FeedLoad.from_json(raw)


def _file_state(path: Path) -> tuple[int | None, int | None]:
    try:
        stat = path.stat()
    except OSError:
        return (None, None)
    return (stat.st_mtime_ns, stat.st_size)


def feed_signature(settings: Settings) -> FeedSignature:
    """The feed settings and the state of each feed file, for change detection.

    The signature has two parts: the threat feeds, then the cloud prefixes.
    A file reads as its modification time in nanoseconds and its size. An
    absent file reads as ``None``. The check is a ``stat`` call for each file.
    """
    data_dir = Path(settings.blocklist_data_dir)
    files: list[tuple[str, int | None, int | None]] = []
    for source in settings.blocklist_sources:
        name = _FEED_FILES.get(source)
        if name is None:
            files.append((source, None, None))
            continue
        files.append((source, *_file_state(data_dir / name)))
    cloud_dir = Path(settings.cloud_prefix_data_dir)
    blocklist_part = (
        str(data_dir),
        tuple(settings.blocklist_sources),
        bool(settings.spamhaus_license_acknowledged),
        tuple(files),
    )
    cloud_part = (
        str(cloud_dir),
        tuple((name, *_file_state(cloud_dir / name)) for name in _CLOUD_FILES),
    )
    return (blocklist_part, cloud_part)


def _part(signature: FeedSignature | None, index: int) -> Any:
    if signature is None or len(signature) != 2:
        return None
    return signature[index]


def _counts(db: BlocklistDB) -> dict[str, int]:
    entries = getattr(db, "entry_counts", None) or {}
    return {source: int(entries.get(source, 0)) for source in db.loaded_sources}


def _skipped(db: BlocklistDB) -> dict[str, int]:
    return dict(getattr(db, "skipped_counts", None) or {})


def _not_loaded(db: BlocklistDB, settings: Settings) -> dict[str, str]:
    """The configured feeds that ``db`` does not hold, with the cause of each."""
    out: dict[str, str] = {}
    for source in db.missing_sources:
        error = db.load_errors.get(source)
        if source == "spamhaus_drop" and not settings.spamhaus_license_acknowledged:
            out[source] = NO_LICENSE
        elif error is not None:
            out[source] = UNREAD if isinstance(error, _RETRY_ERRORS) else UNPARSED
        elif source in db.file_mtimes:
            # The loader sets the time of each file that it finds.
            out[source] = EMPTY
        else:
            out[source] = PENDING
    return out


def feeds_not_loaded(settings: Settings, load: FeedLoad) -> dict[str, str]:
    """The feeds whose file is on disk and that ``load`` does not hold.

    The value is the cause of each. An absent file is not in the result,
    because the callers report it by the files. The operator writes the seed
    list, and an empty one is a legal state. A seed list is in the result when it
    does not parse, when soc-ai cannot read it, or when it holds entries and
    soc-ai cannot use any of them.

    A failed reload keeps the whole old set, so a new file of another feed
    waits for the next reload that succeeds. Such a feed reads :data:`HELD`.
    """
    out: dict[str, str] = {}
    for source in settings.blocklist_sources:
        name = _FEED_FILES.get(source)
        if name is None or source in load.counts:
            continue
        if _file_state(Path(settings.blocklist_data_dir) / name) == (None, None):
            continue
        cause = load.not_loaded.get(source, PENDING)
        if source == "internal_seed" and not (
            cause in (UNPARSED, UNREAD) or (cause == EMPTY and load.skipped.get(source))
        ):
            continue
        if cause == PENDING and load.failure:
            cause = HELD
        out[source] = cause
    return out


def not_loaded_sentence(source: str, cause: str) -> str:
    """The operator sentence for one feed of :func:`feeds_not_loaded`."""
    words = _NOT_LOADED_WORDS.get(cause, _NOT_LOADED_WORDS[PENDING])
    return f"soc-ai did not load the feed {source}, {words}."


def _counts_words(counts: dict[str, int]) -> str:
    if not counts:
        return "no feed"
    return ", ".join(f"{source} {n}" for source, n in counts.items())


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


class FeedReloader:
    """Reload the threat feeds of one app when a file or a setting changes.

    ``state`` is the ``app.state`` of the app. It holds ``settings`` and
    ``enrichment``. Only this class assigns ``state.enrichment`` after start.
    """

    def __init__(
        self,
        state: Any,
        *,
        signature: FeedSignature | None,
        loaded_at: datetime | None = None,
    ) -> None:
        self._state = state
        self._signature = signature
        # The parts of the set that the app uses now. A part whose files
        # did not change keeps its object at a reload.
        self._blocklist_signature = _part(signature, 0)
        self._cloud_signature = _part(signature, 1)
        # After a failure outside the files: the files, and the time of the
        # next try of the same files.
        self._retry_signature: FeedSignature | None = None
        self._retry_at = 0.0
        self._lock = asyncio.Lock()
        enrichment = state.enrichment
        self.last = FeedLoad(
            loaded_at=loaded_at or datetime.now(UTC),
            counts=_counts(enrichment.blocklist),
            skipped=_skipped(enrichment.blocklist),
            not_loaded=_not_loaded(enrichment.blocklist, state.settings),
        )
        write_load_record(state.settings, self.last)

    async def check(self) -> bool:
        """Reload when a feed file or a feed setting changed. True on a swap."""
        settings = self._state.settings
        signature = await asyncio.to_thread(feed_signature, settings)
        if signature == self._signature:
            return False
        if signature == self._retry_signature and time.monotonic() < self._retry_at:
            return False
        return await self.reload(signature=signature)

    async def reload(self, *, signature: FeedSignature | None = None) -> bool:
        """Build a new set of feeds and swap it in. True on a swap.

        On a failure the old set stays, and ``last`` records the failure.
        """
        from soc_ai.tools.enrichment import load_blocklist  # noqa: PLC0415 - import cycle

        async with self._lock:
            settings = self._state.settings
            if signature is None:
                signature = await asyncio.to_thread(feed_signature, settings)
            old = self._state.enrichment
            blocklist_part = _part(signature, 0)
            cloud_part = _part(signature, 1)
            new_db = old.blocklist
            new_cloud = old.cloud
            try:
                if blocklist_part is None or blocklist_part != self._blocklist_signature:
                    new_db = await asyncio.to_thread(load_blocklist, settings)
                if cloud_part is None or cloud_part != self._cloud_signature:
                    new_cloud = await asyncio.to_thread(
                        CloudPrefixDB.from_dir, Path(settings.cloud_prefix_data_dir)
                    )
            except Exception as exc:
                self._fail(signature, f"the load raised {type(exc).__name__}: {exc}", retry=True)
                return False
            if new_db is not old.blocklist:
                # A feed whose new file is empty or absent drops out, as at a
                # restart. A feed whose new file exists but does not load
                # keeps the whole old set.
                configured = set(settings.blocklist_sources)
                errors = getattr(new_db, "load_errors", {})
                failed = {
                    source: errors[source]
                    for source in old.blocklist.loaded_sources
                    if source in configured and source in errors
                }
                unread = [s for s, e in failed.items() if isinstance(e, _RETRY_ERRORS)]
                unparsed = [s for s in failed if s not in unread]
                if unparsed:
                    reason = _feeds_reason(unparsed, "does not parse", "do not parse")
                    self._fail(signature, reason, retry=False)
                    return False
                if unread:
                    reason = _unread_reason(unread)
                    self._fail(signature, reason, retry=True)
                    return False
            # One assignment. A reader holds the old object or the new one.
            self._state.enrichment = dataclasses.replace(old, blocklist=new_db, cloud=new_cloud)
            self._signature = signature
            self._blocklist_signature = blocklist_part
            self._cloud_signature = cloud_part
            self._retry_signature = None
            self.last = FeedLoad(
                loaded_at=datetime.now(UTC),
                counts=_counts(new_db),
                skipped=_skipped(new_db),
                not_loaded=_not_loaded(new_db, settings),
            )
            write_load_record(settings, self.last)
            _LOGGER.info(
                "threat feeds: soc-ai loaded the feeds again after a change. Entries: %s.",
                _counts_words(self.last.counts),
            )
            return True

    def _fail(self, signature: FeedSignature, reason: str, *, retry: bool) -> None:
        if retry:
            # The cause is outside the files. The same files get one more
            # try after the wait, and a change of a file tries at once.
            self._retry_signature = signature
            self._retry_at = time.monotonic() + FEED_RETRY_SECONDS
            then = f"soc-ai tries again in {FEED_RETRY_SECONDS // 60} minutes."
        else:
            # The same files fail the same way, so the next check does not try
            # them again. A change of a file or a setting tries again.
            self._signature = signature
            self._retry_signature = None
            then = "Correct the file. soc-ai tries again at the next change of a file."
        repeat = reason == self.last.failure
        now = datetime.now(UTC)
        self.last = dataclasses.replace(self.last, failed_at=now, failure=reason, retries=retry)
        write_load_record(self._state.settings, self.last)
        # One warning for each distinct reason.
        level = logging.DEBUG if repeat else logging.WARNING
        _LOGGER.log(
            level,
            "threat feeds: the reload failed because %s. soc-ai keeps the feeds of the "
            "load at %s. %s",
            reason,
            _stamp(self.last.loaded_at),
            then,
        )


def _feeds_reason(sources: list[str], one: str, many: str) -> str:
    if len(sources) == 1:
        return f"the new file of the feed {sources[0]} {one}"
    return f"the new files of the feeds {', '.join(sources)} {many}"


def _unread_reason(sources: list[str]) -> str:
    if len(sources) == 1:
        return f"soc-ai cannot read the new file of the feed {sources[0]}"
    return f"soc-ai cannot read the new files of the feeds {', '.join(sources)}"


async def watch_loop(state: Any, *, interval_s: float | None = None) -> None:
    """Check the threat feeds for a change once each ``interval_s`` seconds.

    With no ``interval_s`` the loop reads :data:`FEED_WATCH_SECONDS` at each
    wait, so a test can make the watch of a real lifespan fast.
    """
    while True:
        await asyncio.sleep(FEED_WATCH_SECONDS if interval_s is None else interval_s)
        reloader = getattr(state, "feed_reloader", None)
        if reloader is None:
            continue
        try:
            await reloader.check()
        except Exception:
            _LOGGER.exception("threat feeds: the change check failed")
