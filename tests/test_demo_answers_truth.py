"""The recorded chat answers of the demo, against the data that a visitor can open.

``scripts/demo/demo_answers.py`` builds the answers. ``tests/test_demo_claims.py`` holds the
statements of the hunts and of the leads. This file holds the peers of a host, the scope and the
next step of a hunt, the datasets of the grid, the labels of a page, and the prose.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from scripts.demo import build_history as hist
from scripts.demo import demo_answers as da
from scripts.demo import mock_es
from scripts.demo import story as st
from soc_ai.demo import fixtures as fx
from soc_ai.webui import host_activity

DOC = fx.load_fixtures()
_LEAD = da.SAMPLE_LEAD + " "


def _source(path: str) -> str:
    return (fx.DEFAULT_FIXTURES.parents[2] / path).read_text(encoding="utf-8")


def _answers(target: str) -> Iterator[tuple[str, str, str]]:
    """The page, the question and the answer of each recorded chat turn, with no label."""
    for chat in DOC["chats"]:
        if target not in ("", chat["target"]):
            continue
        messages = chat["messages"]
        for asked, answer in zip(messages[::2], messages[1::2], strict=True):
            assert answer["content"].startswith(_LEAD)
            yield str(chat["id"]), asked["content"], answer["content"].removeprefix(_LEAD)


def _asked(target: str, question: str) -> dict[str, str]:
    return {page: answer for page, asked, answer in _answers(target) if asked == question}


# --- the peers of a host --------------------------------------------------------

_ADDRESS = {m.name: m.ip for m in st.MACHINES if m.name}
_BURST = re.compile(
    r"In the (?:24 hours before the demo time|same hours), (\S+) opened (?:(\d+) )?connections? "
    r"to (\S+) on port (\d+)(?:, and ports? ([\d, and]+) carr(?:y|ies) ordinary traffic)?"
    r"(?:, and ports? ([\d, and]+) sometimes carr(?:y|ies) ordinary traffic)?\."
)
_ORDINARY = re.compile(
    r"On a working day, (\S+) exchanges traffic with (\S+) "
    r"on ports? (\d+(?:(?:, | and |, and )\d+)*)"
    r"(?:, and sometimes on ports? ([\d, and]+))?\."
)
_LIST = 'The host page lists the peers of the last 24 hours under "Peers".'
# A Wednesday and a Saturday, each at three hours.
STARTS = [datetime(2026, 11, day, hour, 20, tzinfo=UTC) for day in (4, 7) for hour in (1, 9, 17)]


def _ip(name: str) -> str:
    return _ADDRESS.get(name, name)


def _ports(text: str) -> set[int]:
    return {int(port) for port in re.findall(r"\d+", text)}


def _stated_ports(ip: str, answer: str) -> dict[str, set[int]]:
    """Each port that a host answer names, by the address of the peer."""
    found = {}
    for first, _, second, port, more, rare in _BURST.findall(answer):
        found[_ip(second if _ip(first) == ip else first)] = _ports(f"{port} {more} {rare}")
    for _, other, ports, rare in _ORDINARY.findall(answer):
        found[_ip(other)] = _ports(f"{ports} {rare}")
    return found


def _flow(source: dict[str, Any]) -> tuple[str, str, int]:
    return source["source"]["ip"], source["destination"]["ip"], source["destination"]["port"]


@pytest.fixture(scope="module")
def history() -> list[tuple[datetime, tuple[str, str, int]]]:
    return [
        (datetime.fromisoformat(d["_source"]["@timestamp"]), _flow(d["_source"]))
        for d in hist.documents()
        if d["_source"]["event"]["dataset"] == "zeek.conn"
    ]


def _page(ip: str, grid: mock_es.FixtureGrid, now: datetime) -> tuple[Counter[Any], set[str]]:
    """The connections of the host page by (source, target, port), and the peers it lists."""
    body = {
        "size": 0,
        "query": host_activity._conn_query(ip, "now-24h"),
        "aggs": host_activity._conn_aggs(ip, "hour", "now-24h"),
    }
    found = mock_es.search_docs(body, grid.docs, traffic=grid.traffic, now=now)["aggregations"]
    counts: Counter[Any] = Counter()
    for way in ("out", "in"):
        for peer in found[way]["peers"]["buckets"]:
            ends = (ip, peer["key"]) if way == "out" else (peer["key"], ip)
            for port in peer["ports"]["buckets"]:
                counts[(*ends, port["key"])] += port["doc_count"]
    peers, _cut = host_activity._fold_peers(found, ip)
    return counts, {peer.ip for peer in peers}


@pytest.mark.parametrize("now", STARTS, ids=lambda at: at.strftime("%a-%H"))
def test_each_count_of_a_host_answer_is_the_one_of_the_grid_and_of_the_page(
    now: datetime, history: list[tuple[datetime, tuple[str, str, int]]]
) -> None:
    """20 answers stated a daily rate that was higher than the total of the grid (review M1)."""
    grid = mock_es.load_fixture(fx.DEFAULT_FIXTURES, now=now)
    moved = now - fx.week_shift(hist.END, now)
    records = Counter(flow for at, flow in history if moved - timedelta(days=1) <= at <= moved)
    assert records, "the history has records in this window"
    since = st.es_time((now - timedelta(days=1)).replace(tzinfo=None))
    until = st.es_time(now.replace(tzinfo=None))
    for doc in grid.docs:
        source = doc["_source"]
        if source["event"]["dataset"] == "zeek.conn" and since <= source["@timestamp"] <= until:
            records[_flow(source)] += 1
    counted = pairs = 0
    for ip, answer in _asked("host", "Who has it talked to today?").items():
        page, listed = _page(ip, grid, now)
        for other, ports in _stated_ports(ip, answer).items():
            shown = {flow[2] for flow in page if {ip, other} == set(flow[:2])}
            held = {flow[2] for flow in records if {ip, other} == set(flow[:2])}
            # No port of the pair is missing from the answer (re-check, N4).
            assert shown | held <= ports, (ip, other)
            # A weekend has no office traffic. Each stated port is there on a Wednesday.
            assert now.weekday() >= 5 or shown == ports, (ip, other)
            pairs += 1
        for first, count, second, port, *_more in _BURST.findall(answer):
            flow = (_ip(first), _ip(second), int(port))
            assert ip in flow
            assert records[flow] > 0 and page[flow] > 0, (ip, flow)
            assert (flow[0] if flow[1] == ip else flow[1]) in listed, (ip, flow)
            if count:
                assert int(count) == records[flow] == page[flow], (ip, flow)
                counted += 1
    assert counted >= 12
    assert pairs > 60


@pytest.mark.parametrize(
    ("answer", "ports"),
    [
        ("In the same hours, a opened 1 connection to b on port 5.", {5}),
        (
            "In the same hours, a opened 1 connection to b on port 5, and port 6 carries ordinary "
            "traffic, and ports 7 and 8 sometimes carry ordinary traffic.",
            {5, 6, 7, 8},
        ),
        ("On a working day, a exchanges traffic with b on ports 5 and 6.", {5, 6}),
        (
            "On a working day, a exchanges traffic with b on port 5, and sometimes on port 6.",
            {5, 6},
        ),
    ],
)
def test_the_reader_of_an_answer_finds_each_port(answer: str, ports: set[int]) -> None:
    assert _stated_ports("a", answer) == {"b": ports}


def test_a_host_answer_holds_no_rate_and_one_sentence_for_each_peer() -> None:
    names = {m.ip: m.name or m.ip for m in st.MACHINES}
    answers = _asked("host", "Who has it talked to today?")
    assert len(answers) == len(DOC["tables"]["host_machine"])
    for ip, answer in answers.items():
        rest = _ORDINARY.sub("", _BURST.sub("", answer)).strip()
        assert rest == _LIST, (ip, rest)
        assert not re.search(r"\babout\b|\b(?:each|every|a|per) day\b|daily|busiest", answer), ip
        peers = [b if a == names[ip] else a for a, _, b, *_ in _BURST.findall(answer)]
        peers += [other for _, other, *_ in _ORDINARY.findall(answer)]
        assert peers and len(peers) == len(set(peers)), (ip, peers)
    # The page has this label, on a list with peers and on an empty one.
    row = (
        fx.DEFAULT_FIXTURES.parents[2] / "frontend/src/components/HostActivityRow.tsx"
    ).read_text()
    assert row.count('title="Peers"') == 2


def test_each_ordinary_peer_is_there_on_each_working_day(
    history: list[tuple[datetime, tuple[str, str, int]]],
) -> None:
    days: dict[Any, set[Any]] = {}
    for at, (source, target, port) in history:
        days.setdefault((frozenset((source, target)), port), set()).add(at.date())
    # The history starts and ends at noon, so its first and its last day are cut.
    whole = [(hist.START + timedelta(days=n)).date() for n in range(1, hist.DAYS)]
    working = {day for day in whole if day.weekday() < 5}
    assert len(working) > 15
    held = sometimes = 0
    for ip, answer in _asked("host", "Who has it talked to today?").items():
        stated = [(other, ports) for _, other, ports, _ in _ORDINARY.findall(answer)]
        stated += [
            (b if _ip(a) == ip else a, more) for a, _, b, _, more, _ in _BURST.findall(answer)
        ]
        for other, ports in stated:
            for port in _ports(ports):
                assert working <= days[(frozenset((ip, _ip(other))), port)], (ip, other, port)
                held += 1
        rare = [(other, ports) for _, other, _, ports in _ORDINARY.findall(answer)]
        rare += [(b if _ip(a) == ip else a, last) for a, _, b, *_, last in _BURST.findall(answer)]
        for other, ports in rare:
            for port in _ports(ports):
                seen = days[(frozenset((ip, _ip(other))), port)]
                assert len(seen & working) > len(working) / 2, (ip, other, port)
                sometimes += 1
    assert held > 50
    assert sometimes >= 13


# --- the hunts ------------------------------------------------------------------

_HUNTS = {hunt["id"]: hunt for hunt in DOC["hunts"]}
_SCOPE = re.compile(
    r"The search(?:es)? names? (?:no dataset|only (?P<sets>[\w., ]+?))\. "
    r"(?:(?P<open>\d) of the \d searches names? no dataset\. )?"
    r"(?:(?P<all>(?:The|Each) search reads one source host)"
    r"|(?P<some>\d) of the (?P<total>\d) searches reads? one source host, and "
    r"the others? ha(?:s|ve) no such filter"
    r"|(?P<none>The search(?:es)? ha(?:s|ve) no filter on a source host))\. "
    r"The findings name (?P<hosts>[^.]+)\. "
    r'The page shows each search under "Hunt timeline"\.'
)


def _names(text: str | None) -> set[str]:
    return set(re.split(r",? and |, ", text)) if text else set()


def test_the_scope_of_a_hunt_answer_is_the_scope_of_its_steps() -> None:
    """The answer said "no other dataset" and "no other host" with no proof (review M2)."""
    seen: Counter[str] = Counter()
    for hunt_id, answer in _asked("hunt", "What did this hunt not check?").items():
        hunt = _HUNTS[hunt_id]
        if not hunt["report"]:
            assert answer == "This hunt has no report. Its timeline shows each step that it took."
            continue
        assert "no other" not in answer
        stated = _SCOPE.fullmatch(answer)
        assert stated is not None, answer
        steps = [e["payload"] for e in hunt["events"] if e["kind"] == "tool_call"]
        steps = [step for step in steps if step["tool_name"] != "t_lookup_runbook"]
        read, hosts, unnamed = set(), 0, 0
        for args in (step["args"] for step in steps):
            text = str(args)
            sets = set(re.findall(r"event\.dataset:(\S+?)['\"\s]", text))
            sets |= {f"zeek.{name}" for name in args.get("log_types", ())}
            read |= sets
            unnamed += not sets
            hosts += "src_ip" in args or "source.ip:" in text
        assert _names(stated["sets"]) == read, hunt_id
        if read:
            assert int(stated["open"] or 0) == unnamed, hunt_id
        if stated["all"]:
            assert hosts == len(steps), hunt_id
        elif stated["some"]:
            assert (int(stated["some"]), int(stated["total"])) == (hosts, len(steps)), hunt_id
        else:
            assert hosts == 0, hunt_id
        named = {host for finding in hunt["report"]["findings"] for host in finding["hosts"]}
        assert _names(stated["hosts"]) == named, hunt_id
        seen["all" if stated["all"] else "some" if stated["some"] else "none"] += 1
    assert sum(seen.values()) == 14 and len(seen) == 3
    screen = _source("frontend/src/screens/HuntDetail.tsx")
    assert 'title="Hunt timeline"' in screen


# --- the datasets of the grid ---------------------------------------------------


def test_the_count_of_the_datasets_is_the_one_of_each_form_of_the_demo() -> None:
    """The replay demo serves the sample records. The interactive demo adds the history."""
    sample = {d["_source"]["event"]["dataset"] for d in [*DOC["documents"], *DOC["alerts"]]}
    both = sample | {d["_source"]["event"]["dataset"] for d in hist.documents()}
    [answer] = _asked("general", "What datasets do I have?").values()
    first, alerts, others, more, last = answer.split(". ")
    assert first == f"The sample records of this demo hold {len(sample)} datasets"
    named = _names(alerts.removeprefix("The alerts come from "))
    named |= _names(others.removeprefix("The other records come from "))
    assert named == sample
    head, _, total = more.partition(", for a total of ")
    added = _names(head.removeprefix("The grid of the interactive demo also holds "))
    assert added == both - sample and added
    assert total == f"{len(both)} datasets"
    assert last == "A live answer lists the datasets of your own grid."


# --- the next step ----------------------------------------------------------------


def test_a_hunt_answer_points_to_an_investigation_only_when_a_finding_has_one() -> None:
    """5 hunts said "Open the investigation of a finding", and none had one (review m2)."""
    shown = {i["id"]: i for i in DOC["investigations"]}
    seen: Counter[bool] = Counter()
    for hunt_id, answer in _asked("hunt", "What should I check next?").items():
        hunt = _HUNTS[hunt_id]
        opened = hunt.get("finding_investigations") or {}
        links = {n: link["investigation_id"] for n, link in opened.items()}
        for inv in shown.values():
            if inv.get("hunt_id") == hunt_id:
                assert links[str(inv["finding_ordinal"])] == inv["id"], hunt_id
        assert set(links.values()) <= set(shown)
        if not hunt["report"] or hunt["report"].get("recommended_actions"):
            assert "Open the investigation" not in answer, hunt_id
            continue
        assert answer.startswith("The hunt recommends no action. "), hunt_id
        found = re.search(r'Open the investigation of the finding "(.+)" to read', answer)
        titles = [f["title"] for f in hunt["report"]["findings"]]
        if links:
            assert found and str(titles.index(found[1])) in links, hunt_id
        else:
            assert answer.endswith('The page shows what each finding cites under "Findings".')
        seen[bool(links)] += 1
    assert seen == {True: 6, False: 5}
    assert 'title="Findings"' in _source("frontend/src/screens/HuntDetail.tsx")


def test_the_next_step_of_an_investigation_names_a_page_and_a_list_that_exist() -> None:
    """14 answers named a timeline that the host page does not have (review m3)."""
    pages = {m["primary_ip"] for m in DOC["tables"]["host_machine"]}
    found = {i["id"]: i for i in DOC["investigations"]}
    held = 0
    for inv_id, answer in _asked("investigation", "What should I check next?").items():
        assert "timeline" not in answer, inv_id
        inv = found[inv_id]
        if (inv["report"] or {}).get("recommended_actions"):
            assert "Open the host page" not in answer, inv_id
            continue
        stated = re.fullmatch(
            r"The investigation recommends no action\. "
            r'Open the host page of (\S+) and read its connections under "Peers"\. '
            r"The demo changes no record\. A live deployment runs the action\.",
            answer,
        )
        assert stated is not None, answer
        assert _ip(stated[1]) in pages & {inv["src_ip"], inv["dest_ip"]}, inv_id
        held += 1
    assert held >= 10


# --- the verdict ------------------------------------------------------------------

_VERDICT = re.compile(
    r"The verdict is ([a-z ]+?)(?: with a confidence of (\d\.\d\d))?(?=[.,]| for )"
)
_NO_VERDICT = "This investigation has no verdict."


def test_each_investigation_answer_names_the_verdict_that_the_record_has() -> None:
    """The page of a model failure said "no verdict", and its answer said "needs more info"."""
    found = {i["id"]: i for i in DOC["investigations"]}
    seen: Counter[str] = Counter()
    held = set()
    for inv_id, asked, answer in _answers("investigation"):
        inv = found[inv_id]
        # The record of a model failure holds a stand-in verdict, and the page shows none.
        verdict = None if inv["is_fallback"] else inv["verdict"]
        stated = _VERDICT.findall(answer)
        if verdict is None:
            assert not stated and "settle" not in answer, (inv_id, asked)
            if asked != "What should I check next?":
                assert answer.startswith(_NO_VERDICT), (inv_id, asked)
                held.add(inv_id)
            assert ("It has no report." in answer) <= (inv["report"] is None), inv_id
        else:
            assert "no verdict" not in answer, (inv_id, asked)
            for words, confidence in stated:
                assert words.replace(" ", "_") == verdict, (inv_id, asked)
                if confidence:
                    assert confidence == f"{inv['confidence']:.2f}", (inv_id, asked)
                    held.add(inv_id)
        seen[str(verdict)] += 1
    assert held == set(found), "each sample investigation has an answer that states its verdict"
    assert set(seen) == {"None", "true_positive", "false_positive", "needs_more_info"}


def test_the_overnight_answer_counts_the_verdicts_that_the_pages_show() -> None:
    [answer] = _asked("general", "What did overnight look like?").values()
    anchor = datetime.fromisoformat(DOC["anchor"]).replace(tzinfo=None)
    shown = Counter(
        "no verdict" if i["is_fallback"] or not i["verdict"] else i["verdict"].replace("_", " ")
        for i in DOC["investigations"]
        if i["created_at"]
        and anchor - timedelta(hours=12) <= datetime.fromisoformat(i["created_at"]) <= anchor
    )
    stated = re.findall(r"(\d+) (false positive|true positive|needs more info|no verdict)", answer)
    assert {words: int(n) for n, words in stated} == shown


# --- the prose --------------------------------------------------------------------

_END = re.compile(r"(?<=[.!?])[\"']?\s+")


def test_each_answer_has_plain_marks_and_short_sentences() -> None:
    """Some answers copied the report of a model: long sentences, field paths and dashes."""
    wrong, sentences = [], 0
    for page, asked, answer in _answers(""):
        if re.search(r"[—–…;]|\.\.\.|rather than|instead of|\bestate\b|recorded run", answer):
            wrong.append((page, asked, "a mark or a word"))
        # A rule name can hold parentheses. An aside in a sentence cannot.
        if "(" in re.sub(r'"[^"]*"', "", answer):
            wrong.append((page, asked, "an aside"))
        if not re.search(r"[.!?]$", answer):
            wrong.append((page, asked, "no full stop"))
        for sentence in _END.split(answer):
            sentences += 1
            if len(sentence.split()) > 25:
                wrong.append((page, asked, sentence))
        wrong += [(page, asked, m[0]) for m in re.finditer(r"[a-z] The demo changes", answer)]
    assert wrong == []
    assert sentences > 1000


def test_each_number_of_a_rewritten_recording_is_a_number_of_its_report() -> None:
    found = {i["id"]: i for i in DOC["investigations"]}
    recorded = {i["id"] for i in DOC["investigations"] if i["origin"] == "recorded"}
    assert recorded <= set(da.RECORDED_WORDS)
    held = 0
    for inv_id, words in da.RECORDED_WORDS.items():
        inv = found[inv_id]
        source = str([inv["summary"], inv["report"]])
        for number in re.findall(r"(?<![\w-])\d+(?:\.\d+)*", " ".join(words)):
            assert re.search(rf"(?<![\d.]){re.escape(number)}(?!\d)", source), (inv_id, number)
            held += 1
    assert held > 20
