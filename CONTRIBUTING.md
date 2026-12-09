# Contributing to soc-ai

Thanks for the interest in the project. soc-ai is an open, self-hosted LLM triage
assistant for Security Onion. soc-ai is a companion service. The service does not
fork Security Onion.

## Ground rules

- Be respectful to each other. Assume good faith.
- A contributor agrees that each contribution is licensed under the project's
  [Apache-2.0](LICENSE) license.
- **Never commit secrets** or real grid data. That covers `.env`, API keys,
  passwords, TLS keys, SSH keys, host addresses, hostnames and alert dumps. These
  items are gitignored. Check `git diff` before each push.

## Scope and privacy

**By default, soc-ai sends no data off the host.** A feature must not add
default-on egress. Any new network destination has to be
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
uv run pytest                        # coverage gate: 80% (browser E2E excluded)

# Frontend
cd frontend && npm run typecheck && npm test && npm run build
```

Frontend unit tests use vitest and Testing Library. The tests live in
`frontend/src/**/*.test.{ts,tsx}` and run in the happy-dom environment.
`npm run test:watch` gives the watch mode.

`pre-commit` hooks are available: `uv run pre-commit install`.

### Browser smoke test

The Playwright smoke test drives the seeded demo stack against the app that
serves `frontend/dist`. The smoke test walks login, alerts, investigation, hunt and
config. The default pytest run excludes the smoke test, because the coverage-gated
`addopts` carries `--ignore=tests/browser`. The smoke test runs in a separate CI
job. To run the smoke test locally:

```bash
cd frontend && npm ci && npm run build && cd ..   # the app serves frontend/dist
uv run playwright install chromium                 # one-time (CI adds --with-deps)
uv run pytest --override-ini "addopts=" --no-header -v -m browser tests/browser/
```

## Pull requests

1. Branch off `main`. Keep each PR focused.
2. Behavior changes need tests. The suite is fast and offline. The suite reaches no
   live grid and no live model. Mock the upstreams with `AsyncMock` and `respx`.
3. Behavior changes need a changelog entry under `[Unreleased]` in
   [CHANGELOG.md](CHANGELOG.md). That file follows
   [Keep a Changelog](https://keepachangelog.com/).
4. All the checks above must pass.
5. Open the PR with a clear description of the change and the motivation for the
   change.

## Conventions

- **Commits:** imperative, scoped subject lines, such as `fix(api): …` and
  `feat(ui): …`. Explain the *why* in the body.
- **Types:** `mypy --strict` is the gate. Add no new `# type: ignore` without a
  reason.
- **Security boundary:** OQL goes through the field-whitelist validator before
  Elasticsearch. Write tools always go through the human approval gate. Anything
  sent to the Oracle is sanitized first. Do not route around these boundaries.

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
also goes into the `nav` in `mkdocs.yml` and into `PUBLIC_DOCS` in
`scripts/build-public-mirror.sh`.

## Architecture pointers

- `docs/ARCHITECTURE.md`: the system shape.
- `docs/AGENT_TOOLS.md`: the read and write tool surface.
- `docs/SAFETY_MODEL.md`: the trust boundaries.
