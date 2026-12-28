#!/usr/bin/env python3
"""Build the host profiles of a testbed copy from the history of the fake grid.

Usage, with the environment of the app and from the same folder::

    .venv/bin/python scripts/testbed/warm_profiles.py

A fresh store holds no host, no baseline and no group. The app builds them
over its schedules, and the first builds come minutes or hours after the
start. This tool runs the same functions at once, in this order:

1. the store migrations;
2. the host dossier sweep. It finds the machines, their names and their roles;
3. the profile build. It writes the baseline of each host;
4. the network model, one fit, when the ``ml`` extra is installed. It gives
   each host a learned group and writes an observation for a host that departs
   from its group. Without the extra, no analytic of the catalog writes such a
   group comparison;
5. the profile sweep. It compares the last 24 hours with the baselines, writes
   the observations and forms the leads.

The tool calls no model endpoint, starts no program and writes nothing to the
grid. It refuses a grid address or a store that is not on this machine, and a
grid address with a user name. It can run before the app starts or while the
app runs. A second call is safe.

Set ``ENTITY_PROFILES_ENABLED=true`` for the app. With the setting off, the
app does not renew the baselines. Set ``ESTATE_MODEL_ENABLED=true`` also when
the ``ml`` extra is installed.

Exit codes: 0 the store holds measured baselines, 2 refused, 3 no host has a
measured baseline, 5 a step reported an error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.testbed import start_helper  # noqa: E402

EXIT_OK, EXIT_REFUSED, EXIT_UNMEASURED, EXIT_ERROR = 0, 2, 3, 5

# scikit-learn counts the physical processors at its first fit, and joblib starts the
# program lscpu for that count. With OMP_NUM_THREADS, scikit-learn does not count.
# LOKY_MAX_CPU_COUNT stops the program for a direct call of joblib, on a machine with two
# or more processors. start.sh gives the app the same two values.
ONE_PROCESSOR = {"OMP_NUM_THREADS": "1", "LOKY_MAX_CPU_COUNT": "1"}


def refusal(settings: Any) -> str | None:
    """The reason to do nothing, or None. The tool is for a throwaway copy only."""
    from soc_ai.store.db import sqlite_store_file, store_url

    if settings.soc_ai_demo:
        return "this is a demo deployment."
    hosts = [str(url) for url in settings.es_hosts]
    far = "names a grid that is not on this machine"
    fault = start_helper.address_fault(hosts, far=far) if hosts else far
    if fault is not None:
        return f"ES_HOSTS {fault}."
    if sqlite_store_file(store_url(settings)) is None:
        return "the store is not a SQLite file."
    return None


async def grid_gap(elastic: Any, settings: Any) -> str | None:
    """The reason that the grid cannot feed the profile code, or None.

    The profile code reads the network in pages of a composite aggregation. A
    fake grid that does not know it answers an empty object, and the sweeps
    then find a quiet network with no error.
    """
    from soc_ai.so_client.paging import read_pages

    probe = {
        "probe": {"composite": {"size": 1, "sources": [{"k": {"terms": {"field": "source.ip"}}}]}}
    }
    index = settings.events_index_pattern
    answer = await elastic.search(index, {"match_all": {}}, size=0, aggs=probe)
    if "buckets" not in ((answer.aggregations or {}).get("probe") or {}):
        return "the grid does not answer a composite aggregation. The profile sweep needs it."
    pages = await read_pages(
        elastic,
        index,
        {"range": {"@timestamp": {"lte": "now-7d"}}},
        name="probe",
        field="source.ip",
        page_size=1,
        ceiling=1,
    )
    if not pages.buckets:
        return "the grid holds no flow older than 7 days. A baseline needs 7 days of history."
    return None


async def warm(elastic: Any, settings: Any) -> dict[str, Any]:
    """Run the five steps against ``elastic`` and count what the store holds after them."""
    from soc_ai.dossier import profile_job
    from soc_ai.enrichment.host_dossier import run_dossier_refresh
    from soc_ai.hunting.catalog_tiers import effective_catalog
    from soc_ai.hunting.estate_model.job import run_estate_model
    from soc_ai.hunting.prior_sweep import ProfileState, run_prior_sweep
    from soc_ai.oracle.identifiers import effective_internal_identifiers
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
    from soc_ai.store.models import EntityObservation, EntityProfile, HostMachine, Lead
    from sqlalchemy import func, select

    gap = await grid_gap(elastic, settings)
    if gap is not None:
        return {"errors": [gap]}
    errors: list[str] = []
    # The sweep builds the profiles too when the setting is on. One build is enough.
    sweep_settings = settings.model_copy(update={"entity_profiles_enabled": False})
    on = settings.model_copy(update={"entity_profiles_enabled": True, "estate_model_enabled": True})
    engine = make_engine(settings)
    try:
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        dossier = await run_dossier_refresh(elastic, maker, sweep_settings, trigger="manual")
        errors += dossier.errors
        async with maker() as db:
            cidrs = (await effective_internal_identifiers(db, settings)).cidrs
        build = await profile_job.build_profiles(elastic, maker, on, cidrs)
        errors += build.errors
        fit = await run_estate_model(
            db_sessionmaker=maker, settings=on, elastic=elastic, audit=None
        )
        errors += fit.errors
        built = await profile_job.freshness(maker)
        async with maker() as db:
            tiers = await effective_catalog(db, seed=True)
            sweep = await run_prior_sweep(
                elastic=elastic,
                # Learned groups count only when the fit ran.
                settings=on if fit.groups else settings,
                db=db,
                record=True,
                cidrs=cidrs,
                catalog=tiers.specs,
                shadow_ids=tiers.shadow_ids,
                profiles=ProfileState(built_at=built.newest_built_at, stale=False, reason=None),
            )
            await db.commit()
        errors += sweep.errors
        async with maker() as db:
            measured = set(
                await db.scalars(
                    select(EntityProfile.entity_key).where(
                        EntityProfile.entity_kind == "host", EntityProfile.coverage == "measured"
                    )
                )
            )
            machines = (await db.execute(select(HostMachine.name, HostMachine.primary_ip))).all()
            counts = {
                name: int(await db.scalar(select(func.count()).select_from(model)) or 0)
                for name, model in (
                    ("machines", HostMachine),
                    ("profiles", EntityProfile),
                    ("observations", EntityObservation),
                    ("leads", Lead),
                )
            }
    finally:
        await engine.dispose()
    return {
        **counts,
        "measured_hosts": len(measured),
        # The network baseline is under the address of the machine.
        "without_baseline": sorted(
            name.split(".")[0] if name else str(ip) for name, ip in machines if ip not in measured
        ),
        "network_model": fit.state or fit.status,
        "learned_groups": fit.groups,
        "errors": errors,
    }


async def _run(settings: Any) -> dict[str, Any]:
    from soc_ai.so_client.elastic import ElasticClient

    elastic = ElasticClient(settings)
    try:
        return await warm(elastic, settings)
    finally:
        await elastic.aclose()


def report(result: dict[str, Any], *, as_json: bool) -> int:
    """Print the result and return the exit code."""
    if as_json:
        print(json.dumps(result, indent=2))
    elif "machines" in result:
        print(
            f"The store holds {result['machines']} machines and {result['profiles']} profile "
            f"rows. {result['measured_hosts']} host keys have a measured baseline."
        )
        if result["without_baseline"]:
            print(
                "These machines have no measured network baseline: "
                f"{', '.join(result['without_baseline'])}. The history is too short for them."
            )
        print(
            f"Network model: {result['network_model']}. Learned groups: "
            f"{result['learned_groups']}. The sweep wrote {result['observations']} "
            f"observations and formed {result['leads']} leads."
        )
        if result["network_model"] == "unavailable":
            print(
                "No host is compared with its group, because the ml extra is not installed. "
                "Run: uv sync --extra ml"
            )
    for line in result["errors"]:
        print(f"error: {line}", file=sys.stderr)
    if result["errors"]:
        return EXIT_ERROR
    return EXIT_OK if result["measured_hosts"] else EXIT_UNMEASURED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the host profiles of a testbed copy from the history of the fake grid."
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)

    from soc_ai.config import get_settings

    settings = get_settings()
    reason = refusal(settings)
    if reason is not None:
        print(f"Refused: {reason} This tool is for a throwaway copy only.", file=sys.stderr)
        return EXIT_REFUSED
    for name, value in ONE_PROCESSOR.items():
        os.environ.setdefault(name, value)  # before the import of scikit-learn
    return report(asyncio.run(_run(settings)), as_json=args.json)


if __name__ == "__main__":
    sys.exit(main())
