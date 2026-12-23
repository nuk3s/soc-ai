"""Review 2, B2: an open question that the page itself answers gets a note.

The Emotet page asked "What is the actual host at 10.20.10.24? No hostname,
OS, or role could be determined", while its first line named ws-sales-04, a
workstation. The model never saw the Hosts data. The question stays, with a
note that states what soc-ai knows now.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import open_question_notes
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.first_line import HostLabel
from soc_ai.store.models import HostDossier, HostMachine

LABELS = {
    "10.20.10.24": HostLabel(address="10.20.10.24", name="ws-sales-04", role="workstation"),
    "10.20.0.20": HostLabel(address="10.20.0.20", name="fs01", role=None),
    "10.20.0.99": HostLabel(address="10.20.0.99", name=None, role=None),
}


def test_a_host_identity_question_gets_the_name_and_the_role() -> None:
    q = "What is the actual host at 10.20.10.24? No hostname, OS, or role could be determined."
    assert open_question_notes([q], LABELS) == [
        "soc-ai now names 10.20.10.24 as ws-sales-04, a workstation."
    ]


def test_a_name_with_no_role_states_the_name_alone() -> None:
    q = "Which host is 10.20.0.20?"
    assert open_question_notes([q], LABELS) == ["soc-ai now names 10.20.0.20 as fs01."]


def test_negative_controls_get_no_note() -> None:
    questions = [
        # Not about identity, although it names a known address.
        "Did 10.20.10.24 send more data after 08:50?",
        # About identity, but the Hosts data has no name for the address.
        "What is the hostname of 10.20.0.99?",
        # About identity of an address that the page does not know.
        "What is the hostname of 192.0.2.5?",
        # No address at all.
        "Is the cloud provider a known one?",
    ]
    assert open_question_notes(questions, LABELS) == [None, None, None, None]


def test_one_note_for_each_question_in_order() -> None:
    qs = ["Is it benign?", "What is the hostname of 10.20.10.24?"]
    notes = open_question_notes(qs, LABELS)
    assert len(notes) == 2
    assert notes[0] is None
    assert notes[1] == "soc-ai now names 10.20.10.24 as ws-sales-04, a workstation."


# ── The detail route ───────────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app(), client=("testclient", 50000)) as c,
    ):
        yield c


def test_the_detail_sends_a_note_for_a_question_on_a_named_machine(client: TestClient) -> None:
    src = "10.20.10.24"
    question = f"What is the actual host at {src}? No hostname could be determined."

    async def _go() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            machine = HostMachine(
                machine_key="ip:ws",
                name="ws-sales-04",
                names_json=[{"value": "ws-sales-04", "source": "dns"}],
                primary_ip=src,
                address_count=1,
            )
            db.add(machine)
            await db.flush()
            db.add(HostDossier(host_key=src, ip=src, machine_id=machine.id, address_kind="network"))
            await db.commit()
            inv = await inv_svc.create(
                db,
                alert_es_id="ev-b2",
                started_by="tester",
                rule_name="ET Download",
                src_ip=src,
                dest_ip="198.51.100.7",
            )
            await inv_svc.append_events(
                db,
                inv.id,
                [
                    {
                        "sequence": 1,
                        "kind": "investigation_transcript",
                        "payload": {
                            "evidence": [],
                            "open_questions": ["Was the file run?", question],
                        },
                    }
                ],
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.5,
                rationale="r",
                report={"verdict": "needs_more_info"},
            )
            return inv.id

    inv_id = asyncio.run(_go())
    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["openQuestions"] == ["Was the file run?", question]
    assert body["openQuestionNotes"] == [None, f"soc-ai now names {src} as ws-sales-04."]
