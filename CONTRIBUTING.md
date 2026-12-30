# Contributing to soc-ai

Thanks for the interest in the project. soc-ai is open source AI triage and threat hunting
for Security Onion. soc-ai is a companion service. The service does not fork Security Onion.

## Ground rules

- Be respectful to each other. Assume good faith.
- A contributor agrees that each contribution is licensed under the project's
  [Apache-2.0](LICENSE) license.
- **Never commit secrets** or real grid data. That covers `.env`, API keys,
  passwords, TLS keys, SSH keys, host addresses, hostnames and alert dumps. These
  items are gitignored. Check `git diff` before each push.

## Scope and privacy

**With a local model and each egress setting at its default, no alert data
leaves the network.** soc-ai still writes its audit records to the Elasticsearch
of the grid and sends each model call to the gateway of the operator. A feature
must not add default-on egress. Any new network destination has to be
opt-in, off by default, and visible on the egress-policy page. A feed, an API, a
telemetry endpoint and a model call all count as destinations.

[docs/SAFETY_MODEL.md](docs/SAFETY_MODEL.md) documents the trust boundaries: what
the agent may read, what needs human approval, and what the sanitizer strips
before anything cloud-facing. Read the safety model first when a proposal touches
the agent's tools, the approval gate, or an outbound connection. The project
declines a PR that routes around these boundaries, whatever the code quality of
the PR.

## Dev setup

soc-ai needs Python 3.12 and [uv](https://docs.astral.sh/uv/). The frontend
needs Node 22. Node 20 and above works, and CI runs Node 22.

```bash
# Backend
uv sync --all-extras --dev

# Frontend (the React SPA in frontend/)
cd frontend && npm ci
```

Copy `.env.example` to `.env` and fill in the file. `soc_ai/config.py` is the
field reference. For local-only work, `SO_HOST`, `ES_HOSTS` and
`LITELLM_BASE_URL` can point at a lab grid and gateway. Once the file is filled in,
`uv run soc-ai doctor` checks every dependency.

## CI checks

`.github/workflows/ci.yml` gates every push and every pull request. Before a pull
request, run the same commands locally:

```bash
# Backend: every check must pass
uv run ruff check soc_ai/ tests/ scripts/
uv run ruff format --check soc_ai/ tests/ scripts/
uv run mypy soc_ai/                  # strict mode (configured in pyproject.toml)
uv run pytest -n auto --dist loadfile  # coverage gate: 80% (browser E2E excluded)

# Frontend
cd frontend && npm run typecheck && npm test && npm run test:loaded && npm run build && cd ..
```

`npm run test:loaded` runs the same frontend tests in the order of a busy machine. A test
that reads the page before the page is ready fails there.

Run the test files of your change first. Add `--no-cov` when you run one test file. The
coverage gate applies to the full suite.

```bash
uv run pytest tests/test_prose_style.py --no-cov
```

Each backend test has a time limit of 600 seconds. A test that waits with no end fails with
its name, and the session goes on. `tests/hang_limit.py` states the reason for the method.

Frontend unit tests use vitest and Testing Library. The tests live in
`frontend/src/**/*.test.{ts,tsx}` and run in the happy-dom environment.
`npm run test:watch` gives the watch mode.

`npm run build` fails when the entry chunk of the console grows over the limit in
`frontend/src/lib/entryBudget.ts`. Load new shell code on first use with a dynamic
import. Raise the limit only with a reason in the commit message.

`pre-commit` hooks are available: `uv run pre-commit install`.

### Other CI jobs

CI also runs these commands. Run the ones that your change touches.

```bash
# Store tests on PostgreSQL
uv run pytest -m postgres -n auto --dist loadfile --no-cov

# Scale harness: 2,000 hosts
uv run pytest --override-ini "addopts=" --no-header -v -s -m scale tests/scale/ \
  --ignore=tests/scale/test_demo_isolation.py --ignore=tests/scale/test_demo_caches.py

# Demo with many visitors: about 5 minutes in 3 processes
uv run pytest --override-ini "addopts=" --no-header -v -n 3 -m scale \
  tests/scale/test_demo_caches.py tests/scale/test_demo_isolation.py

# Docs site
uv run --group docs mkdocs build --strict

# Dependency audit: these commands need the internet
uv export --frozen --quiet --format requirements-txt --no-hashes --no-emit-project \
  --no-dev --extra postgres --extra ml -o /tmp/requirements.txt
uvx pip-audit==2.10.1 -r /tmp/requirements.txt --no-deps --strict
cd frontend && npm audit --omit=dev --audit-level=high
```

The store tests need an empty PostgreSQL server and a role that can create a database. Set
`SOC_AI_TEST_DATABASE_URL` to `postgresql+asyncpg://USER:PASSWORD@127.0.0.1:5432/DATABASE`.
Without that variable, most of these tests use SQLite, and the tests that need PostgreSQL
skip.

### Load check

Some tests pass on an idle machine and fail on a busy CI runner. `scripts/loaded-gate.sh`
finds them. Run the load check before a release, and after a change to shared fixtures. The
check needs Linux with unprivileged user namespaces.

```bash
scripts/loaded-gate.sh                                 # whole backend suite, 3 repeats
scripts/loaded-gate.sh --cpus 0-3 --repeats 1 tests/test_config.py tests/test_oql.py
```

The check splits the test files into shards and runs all shards at one time. Each shard has
two CPUs with one busy process on each of them. Each shard also has its own network namespace,
so no test reaches a network. The coverage gate is off.

In that namespace, each shard runs as the user with uid 0. A test that skips for root is
skipped in the load check. The usual run of the suite, as another user, covers that test.

`--cpus` sets the CPUs to use. Without it, the check uses all of them. `--times` reads a table
of seconds for each file, and balances the shards of the first repeat with it. Each repeat
writes such a table to its results folder. `--help` lists all options.

The summary gives the counts of passed, failed, and skipped tests, and the count that the
collection expects. It names each failed test and the slowest shard. The exit code is 0 only
when no test failed and each expected test has a result.

### Backend shards

CI runs the backend suite as several jobs, called shards. The list `shard` of the job
`backend` in `.github/workflows/ci.yml` sets the count of shards. Each test file is in
exactly one shard. The file `tests/backend_weights.json` holds the seconds of each long test
file, and `tests/backend_shard.py` divides the files by these times.

One shard covers a part of the code. The job `coverage` combines the data of all shards.
Then it applies the coverage gate to the full suite. This example runs the two halves of the
suite and the gate. It stops at the first shard that fails:

```bash
run_shard() {
  CI_NODE_INDEX=$1 CI_NODE_TOTAL=2 COVERAGE_FILE=coverage-data/shard-$1 \
    uv run pytest -n auto --dist loadfile -p tests.backend_shard --cov-fail-under=0
}
run_shard 1 && run_shard 2 &&
  uv run coverage combine coverage-data/* &&
  uv run coverage report --show-missing --fail-under=80
```

The docstring of `tests/backend_shard.py` gives the commands that measure the times again.

### Browser smoke test

The Playwright smoke test drives the seeded demo stack against the app that
serves `frontend/dist`. The smoke test walks login, alerts, investigation, hunt and
config. The default pytest run excludes the smoke test, because the coverage-gated
`addopts` carries `--ignore=tests/browser`. The smoke test runs in a separate CI
job. To run the smoke test locally:

```bash
cd frontend && npm ci && npm run build && cd ..   # the app serves frontend/dist
uv run playwright install chromium                 # one-time (CI adds --with-deps)
uv run pytest --override-ini "addopts=" -p tests.hang_limit --timeout=600 --timeout-method=signal \
  --no-header -v -m browser tests/browser/
```

CI runs these tests as several jobs, called shards. The list `shard` in
`.github/workflows/ci.yml` sets the count of shards. Each test file is in exactly one
shard. To run one shard, set its number and the count of shards. This example runs the
first of two shards:

```bash
CI_NODE_INDEX=1 CI_NODE_TOTAL=2 \
  uv run pytest --override-ini "addopts=" -p tests.hang_limit --timeout=600 --timeout-method=signal \
    --no-header -v -m browser tests/browser/
```

Each run prints the count of tests in its shard and in the other shards. Without the two
variables, the whole suite runs. Do not run two shards at the same time on one machine.
The test servers of both shards use the same ports.

## Pull requests

1. Branch off `main`. Keep each PR focused.
2. Behavior changes need tests. The suite is offline. The suite reaches no
   live grid and no live model. Mock the upstreams with `AsyncMock` and
   `respx`. The full suite can take most of an hour on four cores.
3. Behavior changes need a changelog entry under `[Unreleased]` in
   [CHANGELOG.md](CHANGELOG.md). That file follows
   [Keep a Changelog](https://keepachangelog.com/). It keeps the last 3 releases. At each
   release, move the oldest section to the top of
   [docs/project/changelog-archive.md](docs/project/changelog-archive.md).
4. All the checks above must pass.
5. Open the PR with a clear description of the change and the motivation for the
   change.

## Public mirror

The GitHub repository is a public mirror of a private canonical repository. The script
`scripts/build-public-mirror.sh` of the canonical repository builds the mirror tree. The script
copies each tracked file. Then it removes each path that `scripts/public-mirror-exclude.txt` lists.

The mirror leaves out these paths:

- The internal docs under `docs/dev/` and `docs/superpowers/`, and the pre-publish checklist of a
  release.
- The design review packets and the dogfood notes.
- The mirror and publish scripts, the exclude list itself, and the dev-only scripts under
  `scripts/dev/`.
- The CI file of the canonical repository and its pin test. GitHub runs
  `.github/workflows/ci.yml`.
- `CLAUDE.md`. This file states the public rules.

The script stops when a top-level page under `docs/` or a page under `docs/releases/` is not on its
allowlist. It also stops when a file of the tree holds a lab host name or a lab address.

A contributor works on the public tree. Each test, each doc link and each check must pass on that
tree. A change must not need a path that the mirror leaves out.

The maintainer applies an accepted pull request to the canonical repository. The next mirror build
then carries the change to GitHub. So the commit on GitHub has a different hash from the commit of
the pull request.

## Conventions

- **Commits:** imperative, scoped subject lines, such as `fix(api): …` and
  `feat(ui): …`. Explain the *why* in the body.
- **Types:** `mypy --strict` is the gate. Add no new `# type: ignore` without a
  reason.
- **Security boundary:** OQL goes through the field-whitelist validator before
  Elasticsearch. A press of the analyst starts each write, except the three
  unattended writes of the safety model. soc-ai replaces the internal
  identifiers that its rules find before it sends a case to the Oracle. A name
  that no rule finds leaves as it is. Do not route around these boundaries.

## Writing style

Write prose in ASD-STE100 Simplified Technical English. This covers docs, changelog entries,
release notes, UI strings, API hints and commit messages.

- One topic per sentence. At most 20 words in an instruction, 25 in a description.
- Active voice, present tense. Imperative for an instruction.
- One term for one thing. Do not vary synonyms.
- No em dash, no en dash, no parenthetical aside, no rhetorical contrast such as "not X but Y".
- State the fact. Then state the reason, in a separate sentence.

`tests/test_prose_style.py` fails when a prose file, a console string or a backend string gains an
em dash or an en dash. `tests/prose_style_baseline.json` records the older counts. Lower the count
of a file when a change removes a dash. The `commit-msg` hook rejects a dash in a commit message.
Install the hook with `uv run pre-commit install --hook-type commit-msg`.

## Docs site

The docs site is built from `mkdocs.yml` and the Markdown files under `docs/`. Serve the site on
the local host with `uv run --group docs mkdocs serve`, then open <http://127.0.0.1:8000/>. Run
`uv run --group docs mkdocs build --strict` before each push of a docs change. A new top-level page
also goes into the `nav` in `mkdocs.yml`. The maintainer adds the page to the allowlist of the
mirror build, so that the page ships. [Public mirror](#public-mirror) states that rule.

## Architecture pointers

- `docs/ARCHITECTURE.md`: the system shape.
- `docs/AGENT_TOOLS.md`: the read and write tool surface.
- `docs/SAFETY_MODEL.md`: the trust boundaries.
