"""BlocklistDB — vendored public IOC blocklists, queried from local files only.

Privacy invariant: NO runtime egress. The data files are downloaded by
the `soc-ai blocklists refresh` CLI subcommand (see refresh.py) and
read at process start. All lookups are pure in-memory dict/set probes.

Sources (initial v1 set):
    urlhaus       - abuse.ch URLhaus (CC0)
    threatfox     - abuse.ch ThreatFox (CC0)
    feodo         - abuse.ch Feodo Tracker (CC0)
    tor           - Tor Project exit-node list (public)
    internal_seed - operator-curated YAML in the deployment repo
    spamhaus_drop - Spamhaus DROP/EDROP (license; default OFF)
"""

from __future__ import annotations

import csv
import json
import logging
import re
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class BlocklistHit:
    """One IOC hit, traceable to its source list + tags."""

    indicator: str
    indicator_type: str  # "ip", "domain", "url", "sha256"
    source: str  # human-readable: "abuse.ch URLhaus"
    tags: tuple[str, ...]
    first_seen: datetime | None = None
    raw_url: str | None = None  # for URLhaus, the original full URL


# The three indicator types a lookup can ask about.
IndicatorKind = str  # "ip" | "domain" | "md5" | "sha1" | "sha256"


@dataclass(frozen=True)
class FeedProfile:
    """What one feed can answer.

    ``kinds`` holds the indicator types that the LOADER of the feed indexes. The
    Tor exit list holds addresses only, so it cannot answer for a domain or a
    file hash. A hash is one type for each algorithm: URLhaus indexes no hash,
    the seed list indexes its hashes as SHA-256, and ThreatFox indexes MD5,
    SHA-1 and SHA-256. A feed that indexes no MD5 cannot clear an MD5.

    ``malware`` is true for a feed of malware infrastructure. A miss on such a
    feed is the only miss that supports "not known malware infrastructure".
    The Tor exit list is an anonymity list: a miss says "not a Tor exit" and
    nothing more. The operator seed list holds only what the operator wrote.

    ``anonymity`` is true for a feed whose match names no threat. A Tor exit
    carries the traffic of anybody. The seed list is not one: the operator
    wrote each entry as a known bad indicator.
    """

    label: str
    kinds: frozenset[IndicatorKind]
    malware: bool
    anonymity: bool = False


FEED_PROFILES: dict[str, FeedProfile] = {
    "urlhaus": FeedProfile("abuse.ch URLhaus", frozenset({"ip", "domain"}), malware=True),
    "threatfox": FeedProfile(
        "abuse.ch ThreatFox", frozenset({"ip", "domain", "md5", "sha1", "sha256"}), malware=True
    ),
    "feodo": FeedProfile("abuse.ch Feodo Tracker", frozenset({"ip"}), malware=True),
    "tor": FeedProfile("Tor Project exit list", frozenset({"ip"}), malware=False, anonymity=True),
    "internal_seed": FeedProfile(
        "internal_seed", frozenset({"ip", "domain", "sha256"}), malware=False
    ),
    "spamhaus_drop": FeedProfile("Spamhaus DROP", frozenset({"ip"}), malware=True),
}

_FEED_OF_LABEL: dict[str, str] = {profile.label: feed for feed, profile in FEED_PROFILES.items()}


def feed_of_hit(hit: BlocklistHit) -> str:
    """The feed key of a hit: ``urlhaus`` for a hit that reads "abuse.ch URLhaus"."""
    return _FEED_OF_LABEL.get(hit.source, hit.source)


def is_anonymity_label(label: object) -> bool:
    """True for the label of an anonymity feed. An unknown label is not one."""
    return any(profile.anonymity and profile.label == label for profile in FEED_PROFILES.values())


def feed_with_article(feed: str) -> str:
    """A feed key as the console writes it: "the feed abuse.ch URLhaus"."""
    profile = FEED_PROFILES.get(feed)
    if profile is not None and profile.anonymity:
        return "the Tor exit list"
    return f"the feed {profile.label if profile is not None else feed}"


@dataclass
class BlocklistDB:
    """In-memory IOC reputation lookup, populated from on-disk files at start.

    Construct via `BlocklistDB.from_dir(data_dir, sources=[...])`.
    Lookups are O(1) dict/set probes; safe to call from hot paths.
    """

    ips: dict[str, list[BlocklistHit]] = field(default_factory=dict)
    domains: dict[str, list[BlocklistHit]] = field(default_factory=dict)
    hashes: dict[str, list[BlocklistHit]] = field(default_factory=dict)
    spamhaus_networks: list[tuple[IPv4Network | IPv6Network, str]] = field(default_factory=list)
    loaded_sources: list[str] = field(default_factory=list)
    missing_sources: list[str] = field(default_factory=list)
    file_mtimes: dict[str, datetime] = field(default_factory=dict)
    entry_counts: dict[str, int] = field(default_factory=dict)
    """The number of entries each loaded feed added, by feed id."""
    skipped_counts: dict[str, int] = field(default_factory=dict)
    """The entries that soc-ai cannot use, by feed id. A feed with none is absent.

    What a normal download holds does not count: a comment, a blank line, a
    column line, an offline URLhaus row and a ThreatFox type that soc-ai does
    not index.
    """
    load_errors: dict[str, Exception] = field(default_factory=dict, repr=False)
    """The error of each feed whose file exists but did not load, by feed id."""

    @classmethod
    def from_dir(
        cls,
        data_dir: Path,
        *,
        sources: list[str],
        spamhaus_license_acknowledged: bool = False,
    ) -> BlocklistDB:
        db = cls()
        for source in sources:
            if source == "spamhaus_drop" and not spamhaus_license_acknowledged:
                _LOGGER.warning(
                    "blocklist source spamhaus_drop is enabled in settings but "
                    "Spamhaus license_acknowledged=False; skipping. Set "
                    "settings.spamhaus_license_acknowledged=True after reading "
                    "the Spamhaus terms (free for non-commercial use only)."
                )
                db.missing_sources.append(source)
                continue
            loader = _LOADERS.get(source)
            if loader is None:
                _LOGGER.warning("unknown blocklist source: %s (skipping)", source)
                db.missing_sources.append(source)
                continue
            filename = _FEED_FILES[source]
            before = db._indicator_count()
            try:
                loader(db, data_dir)
            except FileNotFoundError as e:
                _LOGGER.warning("blocklist source %s: file missing (%s)", source, e)
                db.missing_sources.append(source)
                continue
            except Exception as e:
                # A refresh interrupted mid-download, an upstream row with a null
                # value or a hand-edited seed file all surface here as parse
                # errors. The process must come up regardless: the feed reads as
                # not loaded, and the startup warning in
                # build_local_enrichment_context tells the operator to refresh.
                _LOGGER.warning(
                    "blocklist source %s: cannot parse %s. Error %s: %s. "
                    "The source counts as not loaded",
                    source,
                    data_dir / filename,
                    type(e).__name__,
                    e,
                )
                db.load_errors[source] = e
                # The load stopped part of the way, so its count is no fact.
                db.skipped_counts.pop(source, None)
                db.missing_sources.append(source)
                continue
            if db._indicator_count() == before:
                # The file parsed but held nothing: an error page saved as
                # urlhaus.csv, an empty body, a `{}` dump, or an operator seed
                # list with no entries yet. A feed that indexed nothing did not
                # answer, and blocklist_checked is derived from loaded_sources,
                # so it must not read as "checked, clean".
                _LOGGER.warning(
                    "blocklist source %s: %s holds no indicators. The source counts as not loaded",
                    source,
                    data_dir / filename,
                )
                db.missing_sources.append(source)
                continue
            db.entry_counts[source] = db._indicator_count() - before
            db.loaded_sources.append(source)
        return db

    def _skip(self, source: str, count: int = 1) -> None:
        """Count ``count`` entries of ``source`` that soc-ai cannot use."""
        self.skipped_counts[source] = self.skipped_counts.get(source, 0) + count

    def _indicator_count(self) -> int:
        # Count entries, not keys: a feed whose indicators all overlap an earlier
        # feed adds hits under existing keys, and it did index something.
        return (
            sum(len(hits) for hits in self.ips.values())
            + sum(len(hits) for hits in self.domains.values())
            + sum(len(hits) for hits in self.hashes.values())
            + len(self.spamhaus_networks)
        )

    def feeds_for(self, kind: IndicatorKind) -> list[str]:
        """The loaded feeds that list indicators of ``kind``, in load order."""
        return [
            feed
            for feed in self.loaded_sources
            if (profile := FEED_PROFILES.get(feed)) is not None and kind in profile.kinds
        ]

    def lookup_ip(self, ip: str) -> list[BlocklistHit]:
        key = _norm_ip(ip) or ip
        hits = list(self.ips.get(key, []))
        hits.extend(_spamhaus_lookup(self, key))
        return hits

    def lookup_domain(self, domain: str) -> list[BlocklistHit]:
        return self.domains.get(_norm_domain(domain), [])

    def lookup_hash(self, sha256: str) -> list[BlocklistHit]:
        return self.hashes.get(sha256.lower(), [])


def _load_urlhaus(db: BlocklistDB, data_dir: Path) -> None:
    """Parse abuse.ch URLhaus CSV; populate db.ips and db.domains.

    Filters rows where url_status is "offline" — those URLs are no longer
    serving payloads and indexing them produces FP noise on hosts whose
    IPs were briefly abused historically. Online + unknown rows are kept.
    """
    path = data_dir / "urlhaus.csv"
    if not path.exists():
        raise FileNotFoundError(f"urlhaus.csv not found in {data_dir}")
    db.file_mtimes["urlhaus"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        # URLhaus CSV has comment lines starting with '#'
        rows = (row for row in f if not row.startswith("#"))
        reader = csv.reader(rows, quotechar='"')
        # Columns: id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter.
        # The column line of a download is a comment too, so the first line that
        # is left can be an indicator. Only a line that names the columns is
        # not one.
        for row in reader:
            if not any(cell.strip() for cell in row) or row[0].strip().lower() == "id":
                continue
            if len(row) < 6:
                db._skip("urlhaus")
                continue
            url_status = row[3].strip().lower() if len(row) > 3 else ""
            if url_status == "offline":
                continue
            url = row[2].strip()
            tags_str = row[5].strip()
            tags = tuple(t.strip() for t in tags_str.split(",") if t.strip())
            try:
                first_seen = datetime.fromisoformat(row[1].strip().replace(" ", "T"))
            except (ValueError, IndexError):
                first_seen = None
            host = urlparse(url).hostname
            if host is None:
                db._skip("urlhaus")
                continue
            # If host is a literal IP, index in ips; else in domains.
            if _is_ip_literal(host):
                norm_host = _norm_ip(host) or host
                ip_hit = BlocklistHit(
                    indicator=norm_host,
                    indicator_type="ip",
                    source="abuse.ch URLhaus",
                    tags=tags,
                    first_seen=first_seen,
                    raw_url=url,
                )
                db.ips.setdefault(norm_host, []).append(ip_hit)
            else:
                domain_hit = BlocklistHit(
                    indicator=host,
                    indicator_type="domain",
                    source="abuse.ch URLhaus",
                    tags=tags,
                    first_seen=first_seen,
                    raw_url=url,
                )
                db.domains.setdefault(_norm_domain(host), []).append(domain_hit)


def _norm_ip(s: str) -> str | None:
    """Normalise an IP literal to its canonical (compressed) form.

    Python ≥ 3.9 rejects zero-padded octets in :func:`ipaddress.ip_address`
    (e.g. ``"192.168.001.005"`` raises ``ValueError``), so we pre-strip per-octet
    leading zeros for IPv4-looking strings before calling the stdlib.  The guard
    ``all(p.isdecimal() and p.isascii() for p in parts)`` ensures we only touch
    strings that look like bare ASCII dotted-decimals and leave everything else
    (hostnames, CIDRs, IPv6 with zone ids, non-ASCII digits) to the stdlib.
    Non-IP strings return ``None``.

    This function is *total* — it never raises.
    """
    stripped = s.strip()
    # IPv4-looking: four dot-separated tokens, each all-digits → strip leading zeros.
    parts = stripped.split(".")
    if len(parts) == 4 and all(p.isdecimal() and p.isascii() for p in parts):
        with suppress(ValueError):
            stripped = ".".join(str(int(p)) for p in parts)
    try:
        return ip_address(stripped).compressed
    except ValueError:
        return None


def _norm_domain(name: str) -> str:
    """The key of a name in ``domains``: lower case, with no trailing dot.

    ``listed.example.test.`` with the root dot is the same name. The loaders
    and the lookup both use this key, so the spelling of a feed or of a client
    decides no match.
    """
    return name.lower().removesuffix(".")


def _is_ip_literal(s: str) -> bool:
    return _norm_ip(s) is not None


def _strip_port(ioc_value: str) -> str:
    """Strip a port suffix from a ThreatFox `ip:port` value.

    Handles three shapes:
        '1.2.3.4:443'      -> '1.2.3.4'
        '[2001:db8::1]:443' -> '2001:db8::1'
        '2001:db8::1'      -> '2001:db8::1' (bare IPv6, no port)
    Returns the validated IP literal or '' if neither a v4 nor v6 address.
    """
    raw = ioc_value
    # Bracketed IPv6 with explicit port
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            raw = raw[1:end]
    # IPv4-with-port (single colon, dotted)
    elif raw.count(":") == 1 and "." in raw:
        raw = raw.split(":", 1)[0]
    # else: bare v4 or bare v6 — pass through as-is
    return raw if _is_ip_literal(raw) else ""


def host_indicator(value: str) -> tuple[str, str]:
    """A DNS name, TLS name or HTTP host as (indicator, "ip" or "domain").

    A client can name a server by address, and an HTTP host can carry a port.
    The loaders index a literal address in ``ips`` and no port anywhere, so a
    domain lookup of ``203.0.113.200:8080`` never matched. A name can end with
    a dot, before the port too. The client writes the HTTP host, so the dot
    must not hide a listed name.
    """
    if address := _strip_port(value.strip()):
        return _norm_ip(address) or address, "ip"
    name, _, port = value.rpartition(":")
    if not (name and port.isdecimal() and ":" not in name):
        name = value
    name = name.removesuffix(".") or value
    if literal := _norm_ip(name):
        return literal, "ip"
    return name, "domain"


# The hash rows of a ThreatFox export, by ioc_type.
_THREATFOX_HASH_KINDS: dict[str, str] = {
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}


def _threatfox_type_is_indexed(ioc_type: str) -> bool:
    return ioc_type.startswith("ip") or ioc_type == "domain" or ioc_type in _THREATFOX_HASH_KINDS


def _load_threatfox(db: BlocklistDB, data_dir: Path) -> None:
    """Parse abuse.ch ThreatFox JSON; populate db.ips/domains/hashes."""
    path = data_dir / "threatfox.json"
    if not path.exists():
        raise FileNotFoundError(f"threatfox.json not found in {data_dir}")
    db.file_mtimes["threatfox"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    # ThreatFox dump shape: { "<id>": [ { "ioc_value": ..., "ioc_type": ... } ] }
    for entries in data.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                db._skip("threatfox")
                continue
            # ThreatFox has shipped rows with a null ioc_value; `or ""` keeps
            # them from turning into a startup failure.
            ioc_value = str(entry.get("ioc_value") or "").strip()
            ioc_type = str(entry.get("ioc_type") or "").strip()
            tags_str = entry.get("tags", "") or ""
            tags = tuple(t.strip() for t in tags_str.split(",") if t.strip())
            try:
                first_seen = datetime.fromisoformat(entry.get("first_seen", "").replace(" ", "T"))
            except (ValueError, AttributeError):
                first_seen = None
            if not ioc_value:
                # An empty row of a type such as "url" is no entry for soc-ai.
                if _threatfox_type_is_indexed(ioc_type):
                    db._skip("threatfox")
                continue
            # ioc_value for "ip:port" is "1.2.3.4:443"; strip the port.
            if ioc_type.startswith("ip"):
                ip = _strip_port(ioc_value)
                if not ip:
                    db._skip("threatfox")
                    continue
                ip = _norm_ip(ip) or ip
                hit = BlocklistHit(
                    indicator=ip,
                    indicator_type="ip",
                    source="abuse.ch ThreatFox",
                    tags=tags,
                    first_seen=first_seen,
                )
                db.ips.setdefault(ip, []).append(hit)
            elif ioc_type == "domain":
                hit = BlocklistHit(
                    indicator=ioc_value,
                    indicator_type="domain",
                    source="abuse.ch ThreatFox",
                    tags=tags,
                    first_seen=first_seen,
                )
                db.domains.setdefault(_norm_domain(ioc_value), []).append(hit)
            elif (hash_kind := _THREATFOX_HASH_KINDS.get(ioc_type)) is not None:
                # The grid stores MD5 and SHA-1 for a Zeek file and no SHA-256,
                # so a loader that kept SHA-256 rows only could not answer for
                # a hash that the grid holds.
                h = ioc_value.lower()
                hit = BlocklistHit(
                    indicator=h,
                    indicator_type=hash_kind,
                    source="abuse.ch ThreatFox",
                    tags=tags,
                    first_seen=first_seen,
                )
                db.hashes.setdefault(h, []).append(hit)


def _load_feodo(db: BlocklistDB, data_dir: Path) -> None:
    """Parse abuse.ch Feodo Tracker IP blocklist CSV; populate db.ips."""
    path = data_dir / "feodo.csv"
    if not path.exists():
        raise FileNotFoundError(f"feodo.csv not found in {data_dir}")
    db.file_mtimes["feodo"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        rows = (row for row in f if not row.startswith("#") and row.strip())
        reader = csv.reader(rows)
        header_or_first = next(reader, None)
        if header_or_first is None:
            return
        # Header has 'first_seen_utc'; if so skip; else treat as first row.
        if header_or_first and "first_seen_utc" in header_or_first[0].lower():
            pass
        else:
            _process_feodo_row(db, header_or_first)
        for row in reader:
            _process_feodo_row(db, row)


def _process_feodo_row(db: BlocklistDB, row: list[str]) -> None:
    if len(row) < 6:
        db._skip("feodo")
        return
    try:
        first_seen = datetime.fromisoformat(row[0].strip().replace(" ", "T"))
    except (ValueError, IndexError):
        first_seen = None
    ip = _norm_ip(row[1])
    if ip is None:
        # A lookup probes one address, so a range or a word never matches.
        db._skip("feodo")
        return
    malware = row[5].strip()
    tags = ("c2", malware.lower()) if malware else ("c2",)
    hit = BlocklistHit(
        indicator=ip,
        indicator_type="ip",
        source="abuse.ch Feodo Tracker",
        tags=tags,
        first_seen=first_seen,
    )
    db.ips.setdefault(ip, []).append(hit)


def _load_tor(db: BlocklistDB, data_dir: Path) -> None:
    """Parse Tor exit-node list (one IP per line, # comments); populate db.ips."""
    path = data_dir / "tor_exits.txt"
    if not path.exists():
        raise FileNotFoundError(f"tor_exits.txt not found in {data_dir}")
    db.file_mtimes["tor"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            ip = _norm_ip(raw)
            if ip is None:
                _LOGGER.debug("tor: skipping non-IP line %r", raw)
                db._skip("tor")
                continue
            hit = BlocklistHit(
                indicator=ip,
                indicator_type="ip",
                source="Tor Project exit list",
                tags=("tor_exit",),
            )
            db.ips.setdefault(ip, []).append(hit)


_SEED_KEYS: tuple[tuple[str, str], ...] = (
    ("ips", "ip"),
    ("domains", "domain"),
    ("hashes", "sha256"),
)

# A character that no looked-up name holds: a URL, a port, a range, a wildcard,
# a mail address, a defanged name or a list never matches.
_NOT_A_NAME = re.compile(r"[\s/:*@\[\],;]")
# ``198.51.100.1-9`` and ``198.51.100.1-198.51.100.9``. A name can start in the
# same way, so the range is the whole value.
_DASH_RANGE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){0,3}")
# MD5, SHA-1, SHA-256 or SHA-512. ``lookup_hash`` probes each of them.
_HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})", re.IGNORECASE)


def _seed_rule_broken(ind_type: str, indicator: str) -> str | None:
    """Why a lookup can never match ``indicator``, or ``None``.

    An entry that never matches must not count as an entry of the seed list.
    """
    is_address = _norm_ip(indicator) is not None
    if ind_type == "ip":
        # A lookup probes one address, so an indexed range never matches.
        return None if is_address else "The indicator must be one address"
    if ind_type == "domain":
        labels = indicator.removesuffix(".").split(".")
        if (
            is_address
            or not all(labels)
            or _NOT_A_NAME.search(indicator)
            or _DASH_RANGE.fullmatch(indicator)
        ):
            return "The indicator must be one domain name"
        return None
    if _HASH.fullmatch(indicator):
        return None
    return "The indicator must be an MD5, a SHA-1, a SHA-256 or a SHA-512"


def _load_internal_seed(db: BlocklistDB, data_dir: Path) -> None:
    """Parse the operator-curated YAML seed list."""
    import yaml  # noqa: PLC0415 — lazy: only required when this loader runs

    path = data_dir / "internal_seed.yaml"
    if not path.exists():
        raise FileNotFoundError(f"internal_seed.yaml not found in {data_dir}")
    db.file_mtimes["internal_seed"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    def skip(attr: str, entry: Any, rule: str) -> None:
        _LOGGER.warning("internal_seed: skipped %s entry %r. %s", attr, entry, rule)
        db._skip("internal_seed")

    known = {attr for attr, _ in _SEED_KEYS}
    for key, value in data.items():
        if key not in known and value not in (None, "", [], {}):
            _LOGGER.warning(
                "internal_seed: skipped the key %r. The keys are ips, domains and hashes", key
            )
            db._skip("internal_seed", len(value) if isinstance(value, list) else 1)
    for attr, ind_type in _SEED_KEYS:
        entries = data.get(attr) or []
        if not isinstance(entries, list):
            skip(attr, entries, "The key must hold a list")
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                # A bare `- 1.2.3.4` line is the common hand-editing slip; skip
                # it rather than fail the whole seed list.
                skip(attr, entry, "The entry must be a mapping")
                continue
            indicator = str(entry.get("indicator") or "").strip()
            raw_tags = entry.get("tags") or []
            tags = tuple(raw_tags) if isinstance(raw_tags, list) else (str(raw_tags),)
            if not indicator:
                skip(attr, entry, "The entry must have an indicator")
                continue
            if rule := _seed_rule_broken(ind_type, indicator):
                skip(attr, entry, rule)
                continue
            hit = BlocklistHit(
                indicator=indicator,
                indicator_type=ind_type,
                source="internal_seed",
                tags=tags,
            )
            target = getattr(db, attr)
            if ind_type == "ip":
                key_norm = _norm_ip(indicator) or indicator
            elif ind_type == "domain":
                key_norm = _norm_domain(indicator)
            else:
                key_norm = indicator.lower()
            target.setdefault(key_norm, []).append(hit)


def _load_spamhaus_drop(db: BlocklistDB, data_dir: Path) -> None:
    """Parse Spamhaus DROP/EDROP TXT format; populate db.spamhaus_networks.

    Spamhaus is CIDR-based; we keep the CIDR list rather than expanding to
    per-IP entries (CIDRs can be /14 = 250K IPs). CIDRs are pre-parsed at
    load time so per-lookup cost is just CIDR-membership tests, not string
    parsing.
    """
    path = data_dir / "spamhaus_drop.txt"
    if not path.exists():
        raise FileNotFoundError(f"spamhaus_drop.txt not found in {data_dir}")
    db.file_mtimes["spamhaus_drop"] = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    with path.open(encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith(";") or line.startswith("#"):
                continue
            # Format: "192.0.2.0/24 ; SBL12345"
            parts = line.split(";", 1)
            cidr_str = parts[0].strip()
            sbl = parts[1].strip() if len(parts) > 1 else ""
            try:
                net = ip_network(cidr_str, strict=False)
            except ValueError:
                db._skip("spamhaus_drop")
                continue
            db.spamhaus_networks.append((net, sbl))


def _spamhaus_lookup(db: BlocklistDB, ip: str) -> list[BlocklistHit]:
    """Resolve a Spamhaus CIDR membership lookup to BlocklistHit list."""
    if not db.spamhaus_networks:
        return []
    try:
        addr = ip_address(ip)
    except ValueError:
        return []
    hits: list[BlocklistHit] = []
    for net, sbl in db.spamhaus_networks:
        if addr in net:
            hits.append(
                BlocklistHit(
                    indicator=ip,
                    indicator_type="ip",
                    source="Spamhaus DROP",
                    tags=(sbl,) if sbl else (),
                )
            )
    return hits


_FEED_FILES: dict[str, str] = {
    "urlhaus": "urlhaus.csv",
    "threatfox": "threatfox.json",
    "feodo": "feodo.csv",
    "tor": "tor_exits.txt",
    "internal_seed": "internal_seed.yaml",
    "spamhaus_drop": "spamhaus_drop.txt",
}

_LOADERS: dict[str, Callable[[BlocklistDB, Path], None]] = {
    "urlhaus": _load_urlhaus,
    "threatfox": _load_threatfox,
    "feodo": _load_feodo,
    "tor": _load_tor,
    "internal_seed": _load_internal_seed,
    "spamhaus_drop": _load_spamhaus_drop,
}


__all__ = ["BlocklistDB", "BlocklistHit"]
