#!/usr/bin/env python3
"""Keep the range virtual environment equal to the exported lock, and prove it.

``scripts/deploy-range.sh`` runs this on the range with the interpreter of the
range venv. The range has no uv, so the deploy installs a lock export with pip,
and pip alone let the environment drift:

* An interrupted pip uninstall on 2026-10-04 left ``~oc_ai-1.5.2.dist-info``,
  a stash copy of the soc-ai metadata. pip 23.3.2 takes the name soc-ai from
  that copy, then drops the copy as an invalid name. So pip does not see the
  real soc-ai and does not uninstall it. By 2026-12-09 site-packages held the
  metadata of 1.5.2, 1.5.3, 1.6.0 and 1.6.1, and ``importlib.metadata`` gave
  the app 1.6.0 while the tree was 1.6.1.
* ``pip install -r`` adds and pins packages and removes none. 113 packages that
  the lock no longer names stayed, among them opentelemetry-sdk 1.39.1 and
  logfire. The logfire pydantic plugin then failed to import against the
  locked opentelemetry-api 1.45.2 on every grid read.

Standard library only: this must work in the very environment it repairs.

Commands:

  clean VENV                        remove the pip stash debris. pip names each stash with a leading tilde.
  extras VENV REQUIREMENTS          print the installed projects the lock does not name
  drop VENV NAME                    remove every metadata directory of one project, and the files of a wheel copy
  verify VENV REQUIREMENTS PYPROJECT  exit 1 unless the environment matches the lock
  healthz PYPROJECT COMMIT          read /healthz JSON on stdin, exit 1 on a mismatch
"""

from __future__ import annotations

import csv
import importlib.metadata
import importlib.util
import json
import re
import shutil
import sys
import tomllib
from dataclasses import dataclass
from email.parser import HeaderParser
from pathlib import Path

PROJECT = "soc-ai"
# Installer tooling the lock never names. The deploy needs pip to run at all.
KEEP = frozenset({"pip", "setuptools", "wheel"})

# One requirement line of a uv export: "name==1.2.3", "name[extra]==1.2.3 ; marker",
# or "name @ url". Indented lines and "#" lines are comments.
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;\\]+)")
_URL = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*@\s*\S")
# A canonical project name is safe to pass to the shell unquoted.
_SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class DeployError(Exception):
    """A state the deploy must not continue from."""


def canonical(name: str) -> str:
    """The PEP 503 form of a project name, as pip compares names."""
    return re.sub(r"[-_.]+", "-", name).lower()


def site_dirs(venv: Path) -> list[Path]:
    """The site-packages directories of a POSIX venv, once each.

    A venv made on Rocky has ``lib64`` as a link to ``lib``. The resolved path
    keeps one directory from being read twice.
    """
    seen: dict[Path, None] = {}
    for pattern in ("lib/python3*/site-packages", "lib64/python3*/site-packages"):
        for path in sorted(venv.glob(pattern)):
            seen.setdefault(path.resolve(), None)
    if not seen:
        raise DeployError(f"{venv} has no site-packages directory.")
    return list(seen)


@dataclass(frozen=True)
class Installed:
    """One metadata directory in site-packages."""

    name: str
    version: str
    path: Path


def _name_and_version(entry: Path) -> tuple[str, str]:
    """Read Name and Version from a dist-info directory or an egg-info file or directory."""
    if entry.is_dir():
        files = [entry / "METADATA", entry / "PKG-INFO"]
        meta = next((f for f in files if f.is_file()), None)
    else:
        meta = entry
    if meta is None:
        raise DeployError(f"{entry} has no metadata file.")
    headers = HeaderParser().parsestr(meta.read_text(encoding="utf-8", errors="replace"))
    name, version = headers.get("Name"), headers.get("Version")
    if not name or not version:
        raise DeployError(f"{entry} has no readable project name and version.")
    return canonical(str(name)), str(version).strip()


def installed(venv: Path) -> list[Installed]:
    """Every metadata directory in the venv. The pip stash debris is not included."""
    found: list[Installed] = []
    for site in site_dirs(venv):
        for entry in sorted(site.iterdir()):
            if entry.name.startswith("~"):
                continue
            if not entry.name.endswith((".dist-info", ".egg-info")):
                continue
            name, version = _name_and_version(entry)
            found.append(Installed(name, version, entry))
    return found


def debris(venv: Path) -> list[Path]:
    """The entries pip leaves when an uninstall stops halfway.

    pip names every stash with a leading "~". No package or module name starts
    with "~", so nothing importable is ever in this list.
    """
    return [p for site in site_dirs(venv) for p in sorted(site.iterdir()) if p.name.startswith("~")]


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def _record_files(dist: Installed, venv: Path) -> list[Path]:
    """The files that the RECORD of ``dist`` lists inside the venv.

    RECORD paths are relative to the site-packages directory that holds the
    metadata directory, so a console script reads "../../../bin/soc-ai". A line
    that leaves the venv is skipped: the synced tree and the host stay as they
    are, whatever a RECORD says.
    """
    record = dist.path / "RECORD"
    if not record.is_file():
        return []
    root = venv.resolve()
    rows = csv.reader(record.read_text(encoding="utf-8", errors="replace").splitlines())
    found: list[Path] = []
    for row in rows:
        if not row or not row[0]:
            continue
        joined = dist.path.parent / row[0]
        if joined.name in ("", ".", ".."):
            continue
        # The parent resolves and the name does not, so a listed symlink goes
        # and its target stays. pip uninstall does the same.
        path = joined.parent.resolve() / joined.name
        # The metadata directory goes as a whole after its files.
        if path.is_relative_to(dist.path):
            continue
        if path.is_relative_to(root) and path != root:
            found.append(path)
    return found


def uninstall_files(dist: Installed, venv: Path) -> int:
    """Remove the files that ``dist`` lists in its RECORD, as pip uninstall does. Return the count.

    The bytecode of each listed module goes too, because the service writes it
    at run time and no RECORD names it. A directory below site-packages that is
    then empty goes. A file that RECORD does not list keeps its directory, so
    the guard after the editable install still sees a copy that is not clean.
    """
    root = venv.resolve()
    site = dist.path.parent
    count = 0
    touched: set[Path] = set()
    for path in _record_files(dist, venv):
        candidates = [path]
        if path.suffix == ".py":
            candidates += [
                Path(importlib.util.cache_from_source(str(path), optimization=level))
                for level in ("", 1, 2)
            ]
        for candidate in candidates:
            if not candidate.is_relative_to(root):
                continue
            if candidate.is_symlink() or candidate.is_file():
                candidate.unlink()
                count += 1
                touched.add(candidate.parent)
    for start in touched:
        directory = start
        while directory != site and directory.is_relative_to(site) and directory.is_dir():
            if any(directory.iterdir()):
                break
            directory.rmdir()
            directory = directory.parent
    return count


def locked(requirements: Path) -> dict[str, set[str] | None]:
    """Project name to the pinned versions of the lock. None means a URL requirement.

    A uv export can pin one name twice under two markers, so the value is a set.
    The parse is strict. A line it cannot read stops the deploy. Otherwise the
    package on that line would count as an extra and the deploy would remove it.
    """
    pins: dict[str, set[str] | None] = {}
    for number, line in enumerate(requirements.read_text().splitlines(), start=1):
        if not line.strip() or line[0].isspace() or line.startswith("#"):
            continue
        if match := _PIN.match(line):
            versions = pins.setdefault(canonical(match[1]), set())
            if versions is not None:
                versions.add(match[2])
        elif match := _URL.match(line):
            pins[canonical(match[1])] = None
        else:
            raise DeployError(f"{requirements}:{number} is not a requirement line: {line!r}")
    # An empty export would make every installed package an extra.
    if not pins:
        raise DeployError(f"{requirements} names no package.")
    return pins


def tree_version(pyproject: Path) -> str:
    """The version in the pyproject.toml of the synced tree."""
    try:
        project = tomllib.loads(pyproject.read_text())["project"]
        name, version = str(project["name"]), str(project["version"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise DeployError(f"{pyproject} gives no project name and version: {exc!r}.") from exc
    if canonical(name) != PROJECT:
        raise DeployError(f"{pyproject} is not the soc-ai project file.")
    return version


def extras(venv: Path, requirements: Path) -> list[str]:
    """The installed projects that the lock does not name, sorted."""
    pins = locked(requirements)
    names = {dist.name for dist in installed(venv)}
    out = sorted(n for n in names if n not in pins and n not in KEEP and n != PROJECT)
    for name in out:
        if not _SAFE_NAME.match(name):
            raise DeployError(f"The installed project name {name!r} is not safe for the shell.")
    return out


def problems(venv: Path, requirements: Path, pyproject: Path) -> list[str]:
    """Every way the environment differs from the lock and the tree. Empty means it matches."""
    want = tree_version(pyproject)
    pins = locked(requirements)
    dists = installed(venv)
    found: list[str] = []

    for path in debris(venv):
        found.append(f"pip stash debris is still in site-packages: {path.name}.")

    by_name: dict[str, list[Installed]] = {}
    for dist in dists:
        by_name.setdefault(dist.name, []).append(dist)
    for name, group in sorted(by_name.items()):
        if len(group) > 1:
            dirs = ", ".join(d.path.name for d in group)
            found.append(f"{name} has {len(group)} metadata directories: {dirs}.")

    own = by_name.get(PROJECT, [])
    if not own:
        found.append("soc-ai has no metadata directory.")
    for dist in own:
        if dist.version != want:
            found.append(f"soc-ai metadata says {dist.version}. The tree is {want}.")
        if not _editable(dist.path):
            found.append(f"{dist.path.name} is not an editable install of the tree.")

    # What the app reads at import. A metadata directory elsewhere on the path,
    # for example in the tree itself, would show up here and not in site-packages.
    try:
        seen = importlib.metadata.version(PROJECT)
    except importlib.metadata.PackageNotFoundError:
        seen = "nothing"
    if seen != want:
        found.append(f"importlib.metadata gives soc-ai {seen}. The tree is {want}.")

    for name, group in sorted(by_name.items()):
        if name == PROJECT or name in KEEP:
            continue
        if name not in pins:
            found.append(f"{name} {group[0].version} is installed. The lock does not name it.")
            continue
        versions = pins[name]
        if versions is not None and group[0].version not in versions:
            locked_versions = " or ".join(sorted(versions))
            found.append(f"{name} is {group[0].version}. The lock pins {locked_versions}.")
    return found


def _editable(path: Path) -> bool:
    """True when pip recorded the metadata directory as an editable install."""
    try:
        info = json.loads((path / "direct_url.json").read_text())
    except (OSError, ValueError):
        return False
    dir_info = info.get("dir_info") if isinstance(info, dict) else None
    return isinstance(dir_info, dict) and dir_info.get("editable") is True


def check_healthz(body: str, pyproject: Path, commit: str) -> list[str]:
    """The ways a /healthz answer names other code than the deploy shipped."""
    want = tree_version(pyproject)
    try:
        answer = json.loads(body)
    except ValueError:
        return [f"/healthz did not answer JSON: {body[:200]!r}."]
    found: list[str] = []
    if answer.get("version") != want:
        found.append(
            f"/healthz reports version {answer.get('version')}. The synced tree is {want}."
        )
    if answer.get("commit") != commit:
        found.append(
            f"/healthz reports commit {answer.get('commit')}. The deploy stamped {commit}."
        )
    return found


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    command, args = argv[0], argv[1:]
    try:
        if command == "clean" and len(args) == 1:
            for path in debris(Path(args[0])):
                _remove(path)
                print(f"removed pip stash debris {path.name}")
            return 0
        if command == "extras" and len(args) == 2:
            for name in extras(Path(args[0]), Path(args[1])):
                print(name)
            return 0
        if command == "drop" and len(args) == 2:
            venv, target = Path(args[0]), canonical(args[1])
            for dist in installed(venv):
                if dist.name != target:
                    continue
                # A wheel copy owns files in site-packages. Without them gone,
                # the package directory stays, the RECORD that names it goes,
                # and no later deploy can remove it. An editable install lists
                # only its .pth file and the console script, and the editable
                # install that follows writes both again.
                if not _editable(dist.path):
                    count = uninstall_files(dist, venv)
                    print(f"removed {count} files that {dist.path.name} lists")
                _remove(dist.path)
                print(f"removed {dist.path.name}")
            return 0
        if command == "verify" and len(args) == 3:
            venv, requirements, pyproject = (Path(a) for a in args)
            found = problems(venv, requirements, pyproject)
            if found:
                for line in found:
                    print(f"DEPLOY CHECK FAILED: {line}", file=sys.stderr)
                print("The deploy stops before the restart.", file=sys.stderr)
                return 1
            count = len(installed(venv))
            print(
                f"The environment matches the lock. It has {count} projects, and soc-ai is editable."
            )
            return 0
        if command == "healthz" and len(args) == 2:
            pyproject, commit = Path(args[0]), args[1]
            found = check_healthz(sys.stdin.read(), pyproject, commit)
            if found:
                for line in found:
                    print(f"DEPLOY VERSION CHECK FAILED: {line}", file=sys.stderr)
                return 1
            print(f"/healthz reports soc-ai {tree_version(pyproject)} at commit {commit}")
            return 0
    except DeployError as exc:
        print(f"DEPLOY CHECK FAILED: {exc}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
