#!/usr/bin/env bash
# gitleaks-scan.sh: scan a tree for secrets with a pinned gitleaks release.
#
# Review 3, T5: no secret scanner ran in pre-commit, CI or the mirror build.
# The 14 patterns of the mirror build find lab names and addresses, and no key
# format. This script runs gitleaks on the tracked files, or on a tree that the
# caller names (the mirror build passes its output directory).
#
# Usage:
#   scripts/gitleaks-scan.sh [--fetch] [TREE]
#
# With no TREE, the script scans the tracked files of HEAD (`git archive`), so
# a virtual environment or node_modules in the checkout is never scanned.
#
# The release tarball is pinned to a version and a sha256. The script keeps it
# in ${XDG_CACHE_HOME:-~/.cache}/soc-ai/gitleaks-<version>/ and checks the
# sha256 before each scan. It downloads the tarball from the GitHub release
# only with --fetch or GITLEAKS_FETCH=1, so a plain run sends no request.
# GITLEAKS_TARBALL=<path> takes a local copy of the release tarball; the same
# sha256 check applies.
#
# .gitleaksignore lists the known false positives by fingerprint only
# (path:rule:line), never a matched value. The scan runs from the root of the
# tree, so the fingerprints hold paths relative to that root.
#
# Exit: 0 no new finding, 1 a new finding, 2 the scan could not run.
set -euo pipefail

GITLEAKS_VERSION="8.30.1"
# sha256 of gitleaks_8.30.1_linux_x64.tar.gz, from the checksums file of the release.
GITLEAKS_SHA256_LINUX_X64="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_ASSET}"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IGNORE_FILE="$REPO_ROOT/.gitleaksignore"

fetch="${GITLEAKS_FETCH:-0}"
if [[ "${1:-}" == "--fetch" ]]; then
  fetch=1
  shift
fi
TREE="${1:-}"

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "error: this script pins the linux x64 build of gitleaks only." >&2
  exit 2
fi
if [[ ! -f "$IGNORE_FILE" ]]; then
  echo "error: the ignore file is missing: $IGNORE_FILE" >&2
  exit 2
fi

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/soc-ai/gitleaks-${GITLEAKS_VERSION}"
TARBALL="$CACHE/$GITLEAKS_ASSET"
mkdir -p "$CACHE"

if [[ ! -f "$TARBALL" ]]; then
  if [[ -n "${GITLEAKS_TARBALL:-}" ]]; then
    cp "$GITLEAKS_TARBALL" "$TARBALL.part"
  elif [[ "$fetch" == "1" ]]; then
    echo "Downloading gitleaks ${GITLEAKS_VERSION} from the GitHub release ..."
    python3 - "$GITLEAKS_URL" "$TARBALL.part" <<'PY'
import sys
import urllib.request

url, dest = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(url, timeout=60) as resp, open(dest, "wb") as out:  # noqa: S310
    out.write(resp.read())
PY
  else
    echo "error: gitleaks ${GITLEAKS_VERSION} is not in $CACHE." >&2
    echo "  Run scripts/gitleaks-scan.sh --fetch one time to download it from the GitHub release." >&2
    exit 2
  fi
  mv "$TARBALL.part" "$TARBALL"
fi

if ! echo "$GITLEAKS_SHA256_LINUX_X64  $TARBALL" | sha256sum --check --quiet --status; then
  echo "error: the sha256 of $TARBALL does not match the pinned value. The script removes the file." >&2
  rm -f "$TARBALL"
  exit 2
fi

# Extract the binary from the checked tarball for each scan, so a changed
# binary in the cache never runs.
BIN_DIR="$(mktemp -d)"
SCAN_DIR=""
cleanup() {
  rm -rf "$BIN_DIR"
  if [[ -n "$SCAN_DIR" ]]; then rm -rf "$SCAN_DIR"; fi
}
trap cleanup EXIT
tar -xzf "$TARBALL" -C "$BIN_DIR" gitleaks

if [[ -z "$TREE" ]]; then
  SCAN_DIR="$(mktemp -d)"
  git -C "$REPO_ROOT" archive --format=tar HEAD | tar -x -C "$SCAN_DIR"
  TREE="$SCAN_DIR"
fi

echo "Scanning $TREE for secrets with gitleaks ${GITLEAKS_VERSION} ..."
cd "$TREE"
set +e
"$BIN_DIR/gitleaks" dir . --redact --no-banner --verbose --exit-code 1 \
  --gitleaks-ignore-path "$IGNORE_FILE"
status=$?
set -e
if [[ "$status" -eq 0 ]]; then
  echo "  clean: no finding outside .gitleaksignore."
  exit 0
fi
if [[ "$status" -eq 1 ]]; then
  echo "ERROR: gitleaks found a new secret. The output above names the file and the line." >&2
  echo "  Remove the secret. For a false positive, add its fingerprint to .gitleaksignore." >&2
  exit 1
fi
echo "error: gitleaks stopped with exit code $status." >&2
exit 2
