"""The records of the browser tests of the bulk bar (bulk-chat round 2, lane 4).

Each constant is a script for ``test_bulk_needs_you.seeded_stack``: it takes
the path of the store as its one argument. The demo seed holds ten
investigations, so these scripts add:

* thirty investigations that need more info, so the list scrolls under the
  bar at each width;
* a true positive whose report recommends an acknowledge of the curl rule
  of the demo, so an Acknowledge waits on its row (``ACK_RUN``). Only the
  actions of a true positive wait for a person (``action_rules``).
"""

from __future__ import annotations

ACK_RUN = "01BARTESTACK000000000000AB"
# The false positive of the curl rule in the demo seed. Its id holds the time
# of the seed, so the script selects it by its rule and its verdict.
ACK_RULE = "ET POLICY curl User-Agent Outbound"

LISTS = """
import asyncio, sys
from datetime import timedelta
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation

async def main(db_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + db_path)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    now = utcnow()
    for n in range(30):
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=f"bartest-nmi-{n}", started_by="seed",
                rule_name=f"ET BARTEST probe {n}",
            )
            await db.execute(
                update(Investigation).where(Investigation.id == inv.id).values(
                    status="complete", verdict="needs_more_info",
                    event_at=now - timedelta(hours=1 + n), finished_at=now,
                )
            )
            await db.commit()
    await engine.dispose()

asyncio.run(main(sys.argv[1]))
"""

ACK = """
import asyncio, sys
from datetime import timedelta
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation

async def main(db_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + db_path)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    now = utcnow()
    async with maker() as db:
        src = (await db.execute(
            select(Investigation).where(
                Investigation.rule_name == "ACK_RULE",
                Investigation.verdict == "false_positive",
            ).limit(1)
        )).scalar_one()
        report = dict(src.report or {})
        report["verdict"] = "true_positive"
        report["recommended_actions"] = [{
            "tool_name": "ack_alert",
            "rationale": "The curl traffic goes to a known update host. Acknowledge the group.",
        }]
        db.add(Investigation(
            id="ACK_RUN", alert_es_id=src.alert_es_id, rule_name=src.rule_name,
            verdict="true_positive", confidence=0.6, rationale=src.rationale,
            summary=src.summary, report=report, src_ip=src.src_ip, dest_ip=src.dest_ip,
            status="complete", started_by="seed",
            created_at=now - timedelta(minutes=3), finished_at=now - timedelta(minutes=2),
        ))
        await db.commit()
    await engine.dispose()

asyncio.run(main(sys.argv[1]))
""".replace("ACK_RULE", ACK_RULE).replace("ACK_RUN", ACK_RUN)
