#!/usr/bin/env bash
# setup-audit-index.sh: grant soc-ai's analyst-class user the privileges
# needed to write to the monthly soc-ai-audit-YYYY.MM indices.
#
# Without this grant each audit write fails with a 403 (action
# [indices:admin/auto_create] is unauthorized for ... [analyst] on indices
# [soc-ai-audit-YYYY.MM]). The records wait in the store of soc-ai, and soc-ai
# sends them after the grant. An investigation still completes. With
# AUDIT_FAIL_CLOSED=true, the default, each write to Security Onion stops.
#
# soc-ai before 2026-12 wrote one index per UTC day. To merge those daily
# indices into monthly ones, run scripts/consolidate-audit-indices.sh.
#
# Run on the Security Onion manager node as a user with sudo. The script
# uses so-elasticsearch-query, which authenticates against the local
# Elasticsearch via /opt/so/conf/elasticsearch/curl.config (root-only).
#
# Usage:
#   ssh analyst@<so-host> 'sudo bash -s' < scripts/setup-audit-index.sh
#
# OR (interactive on the SO box):
#   sudo bash scripts/setup-audit-index.sh

set -euo pipefail

if ! command -v so-elasticsearch-query >/dev/null 2>&1; then
    echo "ERROR: so-elasticsearch-query not on PATH. Run on the SO manager node." >&2
    exit 2
fi

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (so-elasticsearch-query needs the curl.config)." >&2
    exit 2
fi

ROLE="${ROLE:-analyst}"
INDEX_PATTERN="${INDEX_PATTERN:-soc-ai-audit-*}"

echo "[1/3] fetching current ${ROLE} role definition..."
CUR_JSON=$(so-elasticsearch-query "_security/role/${ROLE}")

# Extract the role body (top-level key is the role name). The role JSON and
# the two names reach Python through the environment, never as source text: a
# role with a document-level-security query carries backslash escapes, and
# spliced into a string literal those were unescaped by Python before
# json.loads ever saw them.
BODY=$(CUR_JSON="${CUR_JSON}" ROLE="${ROLE}" INDEX_PATTERN="${INDEX_PATTERN}" python3 - <<'PY'
import json, os
src = json.loads(os.environ['CUR_JSON'])
role = src[os.environ['ROLE']]
pattern = os.environ['INDEX_PATTERN']
# Drop fields the PUT API rejects.
role.pop('transient_metadata', None)

# Add or update the soc-ai-audit-* index block.
indices = role.get('indices', [])
indices = [
    block for block in indices
    if pattern not in block.get('names', [])
]
indices.append({
    'names': [pattern],
    'privileges': [
        'auto_configure', 'create_index', 'index', 'read',
        'view_index_metadata', 'write',
    ],
    'allow_restricted_indices': False,
})
role['indices'] = indices
print(json.dumps(role))
PY
)

echo "[2/3] writing updated role with ${INDEX_PATTERN} grant..."
RESP=$(so-elasticsearch-query "_security/role/${ROLE}" -X PUT -d "${BODY}")
echo "    response: ${RESP}"

echo "[3/3] verifying grant by issuing a bootstrap PUT for this month's index..."
# One index per UTC month. The settings and the mapping are the ones soc-ai
# sends when it creates each monthly index (soc_ai/audit/logger.py,
# _AUDIT_INDEX_SETTINGS and _AUDIT_INDEX_MAPPINGS). The template may not exist
# yet on a new install, and a month of records with a dynamic payload mapping
# is a month of rejected records. Date detection is off, so no free-text field
# of the index can become a date field.
MONTH=$(date -u +%Y.%m)
INDEX="soc-ai-audit-${MONTH}"
BOOT_BODY='{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"date_detection":false,"properties":{"timestamp":{"type":"date"},"seq":{"type":"long"},"hash":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}},"prev_hash":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}},"kind":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}},"session_id":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}},"payload":{"type":"flattened","ignore_above":8191}}}}'
BOOT_RESP=$(so-elasticsearch-query "${INDEX}" -X PUT -d "${BOOT_BODY}" || true)
echo "    bootstrap response: ${BOOT_RESP}"

cat <<'EOF'

Done. Start a soc-ai investigation again. Then read the output of
journalctl -u soc-ai. It must show no new warning line that starts with
"An audit write failed, so soc-ai keeps the record and writes it later."

EOF
