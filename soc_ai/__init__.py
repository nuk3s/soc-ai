"""soc-ai: AI triage and threat hunting for Security Onion."""

import os
import re
import tomllib
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def _tree_version(root: Path) -> str | None:
    """The version in ``root/pyproject.toml`` when that file is soc-ai's own, else None.

    The name check matters for a wheel install: the package then sits in
    site-packages, and another project can leave a pyproject.toml there.
    """
    try:
        project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
        name, found = project["name"], project["version"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if re.sub(r"[-_.]+", "-", str(name)).lower() != "soc-ai":
        return None
    return str(found)


def _resolve_version(root: Path | None = None) -> str:
    """The version of the code that runs.

    The pyproject.toml beside the package wins when it exists. That is the
    case for a source tree, an editable install and the Docker image, which
    runs from source via PYTHONPATH (--no-install-project) and copies the file
    in. For an editable install the metadata is only a copy made at install
    time, and it can be stale: on 2026-12-12 the range reported 1.6.0 while it
    ran 1.6.1 code, because four soc-ai metadata directories sat in its
    site-packages. A wheel install has no pyproject.toml beside the package,
    so the metadata names the version there. Last resort: a sentinel.
    """
    tree = _tree_version(root or Path(__file__).resolve().parent.parent)
    if tree is not None:
        return tree
    try:
        return version("soc-ai")
    except PackageNotFoundError:
        return "0.0.0+unknown"


def _resolve_commit() -> str | None:
    """The source commit this build was made from, or None if nothing recorded it.

    The version alone cannot identify a build here. Both deployments run the
    image as ``:latest`` and every one of the 1.5.0 builds carries the same
    version string, so "quality dropped after Tuesday" has nothing to attribute
    itself to. ``.dockerignore`` excludes ``.git``, so the running container
    cannot derive this either — it has to be stamped in at build time, which the
    Dockerfile does through ``ARG SOC_AI_COMMIT`` → this variable.

    None for a source checkout that was never built through that path, and
    stored as None rather than guessed: an unstamped build is a real state, and
    a wrong commit is worse than a missing one when the whole point is
    attribution.
    """
    sha = (os.environ.get("SOC_AI_COMMIT") or "").strip()
    return sha or None


__version__ = _resolve_version()
__commit__ = _resolve_commit()

__all__ = ["__commit__", "__version__"]
