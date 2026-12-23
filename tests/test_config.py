"""Tests for :mod:`soc_ai.config`."""

from __future__ import annotations

import json
import re
from ipaddress import IPv4Network
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError
from soc_ai.config import Settings, get_settings


def _setenv_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SO_HOST", "https://so.example.com")
    monkeypatch.setenv("SO_USERNAME", "analyst")
    monkeypatch.setenv("SO_PASSWORD", "password123")
    monkeypatch.setenv("ES_HOSTS", "https://so.example.com:9200")
    monkeypatch.setenv("LITELLM_BASE_URL", "http://localhost:4000")


def test_settings_loads_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    s = Settings()
    assert str(s.so_host).startswith("https://so.example.com")
    assert s.so_username == "analyst"
    assert isinstance(s.so_password, SecretStr)
    assert s.so_password.get_secret_value() == "password123"
    assert len(s.es_hosts) == 1


def test_analyst_model_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("ANALYST_MODEL", "my-real-model")
    assert Settings().analyst_model == "my-real-model"


def test_heavy_model_is_deprecated_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    """The old HEAVY_MODEL env var still populates analyst_model (back-compat)."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("HEAVY_MODEL", "legacy-named-model")
    assert Settings().analyst_model == "legacy-named-model"


def test_oracle_model_defaults_are_claude_opus_5(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both Claude call-site defaults pin to claude-opus-5.

    ``oracle_model`` is the in-product second opinion; ``claude_oracle_model``
    is the eval judge. A runtime env var or a stored config override can still
    shadow these — this pins the shipped default only.
    """
    _setenv_required(monkeypatch)
    monkeypatch.delenv("ORACLE_MODEL", raising=False)
    monkeypatch.delenv("CLAUDE_ORACLE_MODEL", raising=False)
    s = Settings()
    assert s.oracle_model == "claude-opus-5"
    assert s.claude_oracle_model == "claude-opus-5"


def test_env_example_oracle_models_match_shipped_defaults() -> None:
    """.env.example's model lines track the Settings defaults.

    The example file is what operators copy; a stale model id there quietly
    pins fresh installs to a superseded model (line 183 sat on claude-opus-4-7
    long after the default moved on). Parse the live (uncommented) lines and
    compare against the class defaults.
    """
    env_example = Path(__file__).resolve().parent.parent / ".env.example"
    values: dict[str, str] = {}
    for raw_line in env_example.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    assert values.get("ORACLE_MODEL") == Settings.model_fields["oracle_model"].default
    assert values.get("CLAUDE_ORACLE_MODEL") == Settings.model_fields["claude_oracle_model"].default


def test_env_example_commented_timeout_defaults_match_settings() -> None:
    """Every commented-out value in the Timeouts & retries block is the code default.

    The block's header promises exactly that, and an operator sizing the timeout
    ladder uncomments a line believing it is a no-op. AUTO_TRIAGE_PER_TARGET_TIMEOUT_S
    sat at 600 after the default moved to 1200. Only class defaults are read, so
    no env is needed.
    """
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    start = text.index("# --- Timeouts & retries")
    end = text.find("\n# ---", start + 1)
    block = text[start:end] if end != -1 else text[start:]
    pairs = re.findall(r"(?m)^# ([A-Z_]+)=(\S+)$", block)
    assert pairs, "no commented defaults found in the Timeouts & retries block"
    for key, value in pairs:
        field = key.lower()
        assert field in Settings.model_fields, f"{key} is not a Settings field"
        default = Settings.model_fields[field].default
        assert str(default) == value, (
            f".env.example says {key}={value}; the code default is {default}"
        )


def test_soc_ai_port_rejects_host_ip_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    """``SOC_AI_PORT`` is the plain host port; the host interface is ``SOC_AI_BIND``.

    compose feeds the same .env to the container, so an ``IP:PORT`` value here
    (the shape Docker accepts in a publish spec) reaches this int field and the
    container fails validation before it listens. DOCKER.md's loopback recipe is
    pinned to SOC_AI_BIND in tests/test_docs_accuracy.py for that reason.
    """
    _setenv_required(monkeypatch)
    monkeypatch.setenv("SOC_AI_PORT", "127.0.0.1:8443")
    with pytest.raises(ValidationError, match="soc_ai_port"):
        Settings()


def test_audit_redact_defaults_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Audit redaction is default-on (shared ES cluster; secret-shape only)."""
    _setenv_required(monkeypatch)
    assert Settings().audit_redact is True


def test_missing_required_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SO_HOST", "https://so.example.com")
    # SO_USERNAME, SO_PASSWORD, ES_HOSTS, LITELLM_BASE_URL all missing
    with pytest.raises(ValidationError) as excinfo:
        Settings()
    missing_fields = {err["loc"][0] for err in excinfo.value.errors()}
    assert "so_username" in missing_fields
    assert "so_password" in missing_fields
    assert "es_hosts" in missing_fields
    assert "litellm_base_url" in missing_fields


def test_so_ssh_host_defaults_empty_no_lab_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """The package ships no environment-specific sensor IP (pcap off by default)."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.so_ssh_host == ""
    assert s.pcap_enabled is False


def test_pcap_enabled_requires_ssh_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enabling PCAP without a sensor host fails fast at startup."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("PCAP_ENABLED", "true")
    with pytest.raises(ValidationError) as excinfo:
        Settings()
    assert "SO_SSH_HOST" in str(excinfo.value)
    # ...and it's satisfied once the host is provided
    monkeypatch.setenv("SO_SSH_HOST", "sensor.example.com")
    assert Settings().so_ssh_host == "sensor.example.com"


def test_es_hosts_csv_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("ES_HOSTS", "https://a.example.com:9200,https://b.example.com:9200")
    s = Settings()
    assert len(s.es_hosts) == 2
    assert any("a.example.com" in str(h) for h in s.es_hosts)
    assert any("b.example.com" in str(h) for h in s.es_hosts)


@pytest.mark.parametrize(
    ("key", "items"),
    [
        ("ES_HOSTS", ["https://a.example.com:9200/", "https://[2001:db8::1]:9200/"]),
        ("INTERNAL_CIDRS", ["10.0.0.0/8", "2001:db8::/32"]),
        ("BLOCKLIST_SOURCES", ["urlhaus", "tor"]),
        ("PROXY_TRUSTED_IPS", ["192.0.2.1", "192.0.2.2"]),
    ],
)
def test_a_json_list_loads_for_each_list_setting(
    monkeypatch: pytest.MonkeyPatch, key: str, items: list[str]
) -> None:
    """The validator gave the JSON text back as a string, and Settings refused it.
    An install with the JSON form in .env did not start."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv(key, f" {json.dumps(items)} ")
    assert [str(item) for item in getattr(Settings(), key.lower())] == items


def test_a_broken_json_list_names_the_expected_form(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("ES_HOSTS", "[https://a.example.com:9200]")
    with pytest.raises(ValidationError, match="must be a JSON list of quoted strings"):
        Settings()


def test_internal_cidrs_csv_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("INTERNAL_CIDRS", "10.0.0.0/8,172.16.0.0/12")
    s = Settings()
    assert IPv4Network("10.0.0.0/8") in s.internal_cidrs
    assert IPv4Network("172.16.0.0/12") in s.internal_cidrs


def test_internal_cidrs_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    s = Settings()
    # RFC1918 trio comes from defaults.
    assert len(s.internal_cidrs) == 3
    assert IPv4Network("192.168.0.0/16") in s.internal_cidrs


def test_use_connect_api_false_when_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.use_connect_api is False


def test_use_connect_api_true_when_both_set(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("SO_CLIENT_ID", "client-abc")
    monkeypatch.setenv("SO_CLIENT_SECRET", "secret-xyz")
    s = Settings()
    assert s.use_connect_api is True


def test_use_connect_api_false_when_only_id_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("SO_CLIENT_ID", "client-abc")
    # Secret intentionally missing
    s = Settings()
    assert s.use_connect_api is False


def test_network_is_internal_v4(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.network_is_internal("10.5.5.5") is True
    assert s.network_is_internal("192.168.1.50") is True
    assert s.network_is_internal("8.8.8.8") is False
    assert s.network_is_internal("not-an-ip") is False


def test_network_is_internal_v6_falls_through(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    # Default config has only IPv4 CIDRs, so any IPv6 should be "external".
    s = Settings()
    assert s.network_is_internal("fe80::1") is False
    assert s.network_is_internal("::1") is False


def test_secret_str_redacts_in_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    s = Settings()
    assert "password123" not in repr(s)
    assert "SecretStr" in repr(s.so_password)


def test_get_settings_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    a = get_settings()
    b = get_settings()
    assert a is b


def test_so_ca_bundle_accepts_path(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("SO_CA_BUNDLE", "/etc/pki/ca.pem")
    s = Settings()
    assert s.so_ca_bundle == Path("/etc/pki/ca.pem")


def test_blank_tls_cert_and_key_are_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """A verbatim ``.env.example`` ships ``SOC_AI_TLS_CERT=`` / ``SOC_AI_TLS_KEY=``
    bare; both must read as unset (plain HTTP), not ``Path(".")``."""
    from soc_ai import cli

    _setenv_required(monkeypatch)
    monkeypatch.setenv("SOC_AI_TLS_CERT", "")
    monkeypatch.setenv("SOC_AI_TLS_KEY", "")
    s = Settings()
    assert s.soc_ai_tls_cert is None
    assert s.soc_ai_tls_key is None
    monkeypatch.setattr(cli, "get_settings", lambda: s)
    assert cli._resolve_base_url(None).startswith("http://")


def test_log_level_is_normalised_to_uppercase(monkeypatch: pytest.MonkeyPatch) -> None:
    """``logging.basicConfig`` only accepts upper-case level names, so the
    uvicorn-style lowercase spelling must be normalised rather than crash serve."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("LOG_LEVEL", "debug")
    assert Settings().log_level == "DEBUG"
    monkeypatch.setenv("LOG_LEVEL", " warning ")
    assert Settings().log_level == "WARNING"


def test_log_level_rejects_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("LOG_LEVEL", "verbose")
    with pytest.raises(ValidationError, match="LOG_LEVEL"):
        Settings()


def test_blank_provider_keys_are_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """The optional API keys / webhook URL ship bare in ``.env.example``; a blank
    value must be ``None`` so every ``is not None`` feature gate stays off."""
    _setenv_required(monkeypatch)
    fields = {
        "GREYNOISE_API_KEY": "greynoise_api_key",
        "SHODAN_API_KEY": "shodan_api_key",
        "MAXMIND_LICENSE_KEY": "maxmind_license_key",
        "ABUSE_CH_AUTH_KEY": "abuse_ch_auth_key",
        "NOTIFY_WEBHOOK_URL": "notify_webhook_url",
        "CRAWL4AI_TOKEN": "crawl4ai_token",
    }
    for env_name in fields:
        monkeypatch.setenv(env_name, "")
    s = Settings()
    for env_name, attr in fields.items():
        assert getattr(s, attr) is None, env_name


def test_blocklist_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """New blocklist + maxmind settings have sane defaults."""
    _setenv_required(monkeypatch)
    # conftest's clean_env points these at empty tmp dirs; this test is about the
    # shipped defaults, so drop the override.
    for name in ("BLOCKLIST_DATA_DIR", "MAXMIND_DATA_DIR", "CLOUD_PREFIX_DATA_DIR"):
        monkeypatch.delenv(name)
    s = Settings()
    assert s.blocklist_data_dir.name == "blocklists"
    assert s.maxmind_data_dir.name == "maxmind"
    assert s.blocklist_sources == ["urlhaus", "threatfox", "feodo", "tor", "internal_seed"]
    assert s.maxmind_license_key is None  # opt-in
    assert s.cloud_prefix_data_dir.name == "cloud_prefixes"
    assert s.blocklist_stale_threshold_days == 7
    assert s.spamhaus_license_acknowledged is False


def test_blocklist_sources_can_enable_spamhaus(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spamhaus is opt-in and requires explicit license acknowledgement."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("BLOCKLIST_SOURCES", "urlhaus,spamhaus_drop")
    monkeypatch.setenv("SPAMHAUS_LICENSE_ACKNOWLEDGED", "true")
    s = Settings()
    assert "spamhaus_drop" in s.blocklist_sources
    assert s.spamhaus_license_acknowledged is True


def test_azure_service_tags_url_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """azure_service_tags_url has an explicit default (not magic) so overriding is obvious."""
    _setenv_required(monkeypatch)
    s = Settings()
    url_str = str(s.azure_service_tags_url)
    assert "ServiceTags_Public_" in url_str
    assert url_str.startswith("https://download.microsoft.com/")


def test_azure_service_tags_url_overridable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Operator can point azure_service_tags_url at a newer snapshot via env."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv(
        "AZURE_SERVICE_TAGS_URL",
        "https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63/"
        "ServiceTags_Public_20261201.json",
    )
    s = Settings()
    assert "20261201" in str(s.azure_service_tags_url)


def test_cloud_prefix_stale_threshold_days_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """cloud_prefix_stale_threshold_days defaults to 45."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.cloud_prefix_stale_threshold_days == 45


def test_webui_settings_defaults(settings_kratos: Settings) -> None:
    """Phase-1 web UI settings exist with safe defaults."""
    assert settings_kratos.soc_ai_data_dir == Path("data")
    # The fixture opts into dev-open mode; the production default is asserted in
    # test_api_auth_required_secure_default below.
    assert settings_kratos.api_auth_required is False
    assert settings_kratos.session_ttl_hours == 12
    assert settings_kratos.bootstrap_admin_password is None


def test_api_auth_required_secure_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production default requires API auth (secure-by-default)."""
    _setenv_required(monkeypatch)
    assert Settings().api_auth_required is True


def test_events_index_pattern_single_node_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default index patterns target single-node SO 3.0 (logs-* data streams),
    not the legacy ``*:so-*`` form that matched the wrong index family."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.events_index_pattern == "logs-*"
    assert s.cases_index_pattern == "so-case*"
    assert s.detections_index_pattern == "so-detection*"
    assert s.playbooks_index_pattern == "so-playbook*"


def test_webui_alerts_query_default(settings_kratos: Settings) -> None:
    assert settings_kratos.webui_alerts_query == "tags:alert OR event.kind:alert"


def test_inherit_window_default(settings_kratos: Settings) -> None:
    assert settings_kratos.webui_inherit_window_days == 7


# ---------------------------------------------------------------------------
# Timeout / wall-clock backstop knobs
# ---------------------------------------------------------------------------


def test_timeout_knob_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """The chat/hunt/investigation wall-clock backstops carry the intended
    defaults, and the hunt tier is slower than the investigation-chat tier."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.chat_turn_timeout_s == 300
    assert s.hunt_chat_turn_timeout_s == 600
    assert s.hunt_run_timeout_s == 1800
    assert s.investigation_run_timeout_s == 900
    assert s.investigation_turn_timeout_s == 600
    # A hunt-chat turn is granted more wall-clock than an investigation chat turn.
    assert s.hunt_chat_turn_timeout_s > s.chat_turn_timeout_s
    # The whole-hunt safety net outlasts a single hunt-chat turn.
    assert s.hunt_run_timeout_s > s.hunt_chat_turn_timeout_s
    # The per-turn backstop is a true backstop: larger than a single gateway
    # request timeout so it doesn't cut a turn that is legitimately retrying.
    assert s.investigation_turn_timeout_s > s.litellm_request_timeout_s


def test_timeout_knobs_overridable_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each timeout knob is env-overridable (case-insensitive keys)."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("HUNT_CHAT_TURN_TIMEOUT_S", "720")
    monkeypatch.setenv("HUNT_RUN_TIMEOUT_S", "2400")
    monkeypatch.setenv("INVESTIGATION_RUN_TIMEOUT_S", "1200")
    monkeypatch.setenv("INVESTIGATION_TURN_TIMEOUT_S", "420")
    s = Settings()
    assert s.hunt_chat_turn_timeout_s == 720
    assert s.hunt_run_timeout_s == 2400
    assert s.investigation_run_timeout_s == 1200
    assert s.investigation_turn_timeout_s == 420


# ---------------------------------------------------------------------------
# Auto-ack false-positive settings
# ---------------------------------------------------------------------------


def test_auto_ack_fp_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """auto_ack_fp_enabled defaults OFF (unattended SO write is opt-in), threshold 0.7."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.auto_ack_fp_enabled is False
    assert s.auto_ack_fp_threshold == 0.7


def test_auto_ack_fp_threshold_valid_range(monkeypatch: pytest.MonkeyPatch) -> None:
    """Threshold accepts any float in [0.0, 1.0]."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_ACK_FP_THRESHOLD", "0.9")
    s = Settings()
    assert s.auto_ack_fp_threshold == 0.9


def test_auto_ack_fp_threshold_rejects_below_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """Threshold below 0.0 is rejected with ValidationError."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_ACK_FP_THRESHOLD", "-0.1")
    with pytest.raises(ValidationError):
        Settings()


def test_auto_ack_fp_threshold_rejects_above_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Threshold above 1.0 is rejected with ValidationError."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_ACK_FP_THRESHOLD", "1.5")
    with pytest.raises(ValidationError):
        Settings()


def test_auto_ack_fp_threshold_boundary_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """Boundary values 0.0 and 1.0 are both accepted."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_ACK_FP_THRESHOLD", "0.0")
    assert Settings().auto_ack_fp_threshold == 0.0
    monkeypatch.setenv("AUTO_ACK_FP_THRESHOLD", "1.0")
    assert Settings().auto_ack_fp_threshold == 1.0


# ---------------------------------------------------------------------------
# Auto-triage minimum severity settings
# ---------------------------------------------------------------------------


def test_auto_triage_min_severity_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """auto_triage_min_severity defaults to 'high'."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.auto_triage_min_severity == "high"


def test_auto_triage_min_severity_accepts_all_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    """All valid severity names are accepted and lowercased."""
    _setenv_required(monkeypatch)
    for sev in ("critical", "high", "medium", "low"):
        monkeypatch.setenv("AUTO_TRIAGE_MIN_SEVERITY", sev)
        assert Settings().auto_triage_min_severity == sev


def test_auto_triage_min_severity_lowercases(monkeypatch: pytest.MonkeyPatch) -> None:
    """CRITICAL (uppercase) is accepted and normalised to lowercase."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_TRIAGE_MIN_SEVERITY", "CRITICAL")
    assert Settings().auto_triage_min_severity == "critical"


def test_auto_triage_min_severity_rejects_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unknown severity names are rejected with ValidationError."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("AUTO_TRIAGE_MIN_SEVERITY", "bogus")
    with pytest.raises(ValidationError):
        Settings()


# ---------------------------------------------------------------------------
# Admin config-console whitelist integrity (inc 1: env-only settings surfaced)
# ---------------------------------------------------------------------------


def test_memory_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """E4.2 investigation memory ships OFF (anchoring-bias A/B pending) with the
    documented window/item defaults."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.memory_enabled is False
    assert s.memory_window_days == 90
    assert s.memory_max_items == 3


def test_memory_settings_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    """memory_window_days ∈ [1, 365] and memory_max_items ∈ [1, 5]; boundary
    values pass, out-of-range and junk are rejected."""
    _setenv_required(monkeypatch)
    monkeypatch.setenv("MEMORY_WINDOW_DAYS", "365")
    monkeypatch.setenv("MEMORY_MAX_ITEMS", "5")
    s = Settings()
    assert s.memory_window_days == 365
    assert s.memory_max_items == 5

    monkeypatch.setenv("MEMORY_WINDOW_DAYS", "366")
    with pytest.raises(ValidationError, match="memory_window_days"):
        Settings()
    monkeypatch.setenv("MEMORY_WINDOW_DAYS", "0")
    with pytest.raises(ValidationError, match="memory_window_days"):
        Settings()

    monkeypatch.setenv("MEMORY_WINDOW_DAYS", "90")
    monkeypatch.setenv("MEMORY_MAX_ITEMS", "0")
    with pytest.raises(ValidationError, match="memory_max_items"):
        Settings()
    monkeypatch.setenv("MEMORY_MAX_ITEMS", "six")
    with pytest.raises(ValidationError, match="memory_max_items"):
        Settings()


# Settings reserved for the internal-identifier discovery managed-list UI
# (increments 2/3) — these must NOT be surfaced as plain config rows now.
_RESERVED_INTERNAL_IDENTIFIER_KEYS = frozenset(
    {"internal_cidrs", "oracle_internal_suffixes", "oracle_extra_hosts"}
)

# Settings newly surfaced in increment 1 (env-only → editable in the pane).
_INC1_SURFACED = frozenset(
    {
        "events_index_pattern",
        "cases_index_pattern",
        "detections_index_pattern",
        "playbooks_index_pattern",
        "webui_alerts_query",
        "webui_inherit_window_days",
        "synthesis_confidence_floor",
        "investigator_max_response_tokens",
    }
)


def test_inc1_settings_are_whitelisted() -> None:
    """Every increment-1 setting is registered in the admin whitelist."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    missing = _INC1_SURFACED - set(WHITELIST_BY_KEY)
    assert not missing, f"inc1 settings not whitelisted: {sorted(missing)}"


def test_whitelist_attrs_all_exist_on_settings() -> None:
    """Every whitelisted spec maps to a real, declared Settings attribute."""
    from soc_ai.store.config_overrides import WHITELIST

    fields = set(Settings.model_fields)
    for spec in WHITELIST:
        assert spec.attr in fields, f"{spec.attr} is not a Settings field"


# Non-danger secrets have exactly one home per section: the dedicated API-keys
# panel (enrichment provider keys) or the Notifications section (the outbound
# webhook URL, handled by its own write-only /config/notify/webhook endpoints).
# In BOTH cases the GET /config groups builder filters `not spec.secret`, so the
# value is never rendered — the section membership is only for grouping the
# NON-secret toggles that sit alongside it.
_SECRET_SECTION_HOMES = frozenset({"API keys", "Notifications"})


def test_no_reserved_or_secret_in_rendered_groups() -> None:
    """The rendered settings groups never expose a reserved internal-id or a secret.

    Secrets live in the Danger Zone (connection identity), the dedicated
    write-only "API keys" panel, or the Notifications webhook (its own write-only
    endpoints). The GET /config groups builder filters ``not spec.secret``, so no
    secret is ever rendered — proven directly here per whitelisted secret.
    """
    from soc_ai.store.config_overrides import WHITELIST

    for spec in WHITELIST:
        if spec.danger:
            continue  # Danger Zone handles connection identity + secrets
        if spec.secret:
            # A non-danger secret must live in a recognised secret-home section
            # AND is never rendered by the groups builder (the `not spec.secret`
            # filter in get_config), so it cannot leak via GET /config.
            assert spec.section in _SECRET_SECTION_HOMES, (
                f"{spec.key} is a secret in section {spec.section!r}; a non-danger secret belongs "
                f"in one of {sorted(_SECRET_SECTION_HOMES)} (each handled by write-only endpoints)"
            )
        assert spec.key not in _RESERVED_INTERNAL_IDENTIFIER_KEYS, (
            f"{spec.key} is reserved for the inc 2/3 managed-list UI"
        )


def test_get_config_never_renders_a_secret() -> None:
    """The GET /config groups builder filters every secret — belt to the section test.

    Mirror the exact predicate ``get_config`` uses (``not spec.danger and not
    spec.secret`` within a SECTION_ORDER section) and assert no secret survives it,
    so a secret in a rendered section (e.g. the Notifications webhook) can never
    leak into the groups response.
    """
    from soc_ai.store.config_overrides import SECTION_ORDER, WHITELIST

    rendered = [
        spec
        for section in SECTION_ORDER
        for spec in WHITELIST
        if spec.section == section and not spec.danger and not spec.secret
    ]
    assert all(not spec.secret for spec in rendered)
    # The Notifications webhook secret specifically must be excluded.
    assert not any(spec.key == "notify_webhook_url" for spec in rendered)


def test_inc1_sections_are_in_display_order() -> None:
    """Sections used by inc1 settings appear in SECTION_ORDER, so GET /config
    actually serializes them (the endpoint iterates SECTION_ORDER)."""
    from soc_ai.store.config_overrides import SECTION_ORDER, WHITELIST_BY_KEY

    for key in _INC1_SURFACED:
        section = WHITELIST_BY_KEY[key].section
        assert section in SECTION_ORDER, f"{section!r} (for {key}) missing from SECTION_ORDER"


def test_every_rendered_section_has_a_parent() -> None:
    """Every SECTION_ORDER section maps to a top-level parent (and vice versa).

    GET /config serves ``parent`` per group from SECTION_PARENTS — the Config
    page's two-level nav is built from it. An unmapped section falls back to a
    self-titled top-level bucket (fail-soft), but that's a bug to catch here."""
    from soc_ai.store.config_overrides import SECTION_ORDER, SECTION_PARENTS

    for section in SECTION_ORDER:
        assert section in SECTION_PARENTS, f"{section!r} has no parent in SECTION_PARENTS"
    for section in SECTION_PARENTS:
        assert section in SECTION_ORDER, f"SECTION_PARENTS has stale section {section!r}"


def test_inc1_settings_coerce_from_form_strings() -> None:
    """Each inc1 setting coerces a representative raw form string to its type."""
    from soc_ai.store import config_overrides as cfg

    samples: dict[str, tuple[str, object]] = {
        "events_index_pattern": ("logs-*", "logs-*"),
        "webui_alerts_query": ("event.dataset:suricata.alert", "event.dataset:suricata.alert"),
        "webui_inherit_window_days": ("14", 14),
        "fast_triage_enabled": ("true", True),
        "auto_ack_fp_enabled": ("", False),  # unchecked checkbox → False
        "synthesis_confidence_floor": ("0.6", 0.6),
        "investigator_max_response_tokens": ("16000", 16000),
    }
    for key, (raw, expected) in samples.items():
        assert cfg.coerce(key, raw) == expected


def test_url_setting_rejects_non_http_scheme() -> None:
    """S11: URL settings allow any host (admin intent) but reject non-http(s)
    schemes (file://, gopher:// — SSRF vectors)."""
    from soc_ai.store.config_overrides import coerce

    with pytest.raises(ValueError):
        coerce("searxng_url", "file:///etc/passwd")
    with pytest.raises(ValueError):
        coerce("crawl4ai_url", "gopher://attacker/x")
    # Any host is allowed — an admin may legitimately use an internal service.
    assert coerce("searxng_url", "http://127.0.0.1:8888") == "http://127.0.0.1:8888"
    assert (
        coerce("crawl4ai_url", "https://crawl.internal.example") == "https://crawl.internal.example"
    )
    assert coerce("searxng_url", "") == ""  # unset is fine


def test_misp_url_is_whitelisted_non_secret_online_enrichment() -> None:
    """Dogfood #2 (config-page regroup): misp_api_key's help text pointed at a
    'MISP URL' setting that never existed in WHITELIST — misp_url was env-only
    despite already being a Settings field (config.py). It's now a real,
    UI-editable SettingSpec, co-located with the allow_online_enrichment toggle
    by living in 'Online enrichment'. It's a plain URL, not a secret: MISP_URL
    carries no confidentiality requirement the way an API key does."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    spec = WHITELIST_BY_KEY["misp_url"]
    assert spec.type == "str"
    assert spec.section == "Online enrichment"
    assert spec.secret is False
    assert spec.danger is False
    # MISP_URL feeds the MispClient built once at startup (app.state.misp), not
    # re-read per call — a change needs a restart, unlike its sibling toggle.
    assert spec.hot is False


def test_misp_url_rejects_non_http_scheme() -> None:
    """misp_url is a URL setting like searxng_url/crawl4ai_url — same SSRF guard."""
    from soc_ai.store.config_overrides import coerce

    with pytest.raises(ValueError):
        coerce("misp_url", "file:///etc/passwd")
    assert coerce("misp_url", "https://misp.example.com") == "https://misp.example.com"
    assert coerce("misp_url", "") == ""  # unset is fine


def test_crawl4ai_token_is_a_plain_hot_secret_not_danger_zone() -> None:
    """Dogfood #2: crawl4ai_token required the Danger-Zone typed-confirm ceremony
    despite being read fresh per crawl_page call (soc_ai.tools.crawl_page), never
    baked into a startup-built client — the same shape as shodan_api_key /
    greynoise_api_key. It's now specced the same way: danger=False, secret=True,
    hot=True, rendered in the API-keys panel (section='API keys') instead of the
    Danger Zone, so it sits next to its sibling crawl4ai_enabled/crawl4ai_url
    settings' neighborhood instead of two top-level sections away."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY, api_key_specs

    spec = WHITELIST_BY_KEY["crawl4ai_token"]
    assert spec.danger is False
    assert spec.secret is True
    assert spec.hot is True
    assert spec.section == "API keys"
    assert spec.key in {s.key for s in api_key_specs()}


def test_fast_triage_toggle_default_and_whitelisted(monkeypatch: pytest.MonkeyPatch) -> None:
    """F2: the fast-triage toggle defaults on (current behavior) and is exposed
    in the admin config console with the speed/depth tradeoff note."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    _setenv_required(monkeypatch)
    assert Settings().fast_triage_enabled is True
    spec = WHITELIST_BY_KEY["fast_triage_enabled"]
    assert spec.type == "bool"
    assert "shallower" in spec.help.lower()


def test_csv_env_forms_for_oracle_and_proxy_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: the documented comma-separated env forms for the Oracle
    privacy-gate lists and proxy_trusted_ips must load, not crash Settings.

    Without a ``NoDecode`` annotation, pydantic-settings JSON-decodes a
    complex-typed env value BEFORE the before-validators run, so a bare CSV like
    ``.lan,.local`` raised SettingsError at import/startup — making the app fail
    to boot when the operator followed the docstring.
    """
    _setenv_required(monkeypatch)
    monkeypatch.setenv("ORACLE_INTERNAL_SUFFIXES", ".lan,.local,.myco.internal")
    monkeypatch.setenv("ORACLE_EXTRA_HOSTS", "WIN11-01,APPSERVER01,dbserver")
    monkeypatch.setenv("PROXY_TRUSTED_IPS", "192.0.2.1,192.0.2.2")
    s = Settings()
    assert s.oracle_internal_suffixes == (".lan", ".local", ".myco.internal")
    assert s.oracle_extra_hosts == ["WIN11-01", "APPSERVER01", "dbserver"]
    assert s.proxy_trusted_ips == ["192.0.2.1", "192.0.2.2"]
    # A single bare value must also work (not just multi-item CSV).
    monkeypatch.setenv("PROXY_TRUSTED_IPS", "192.0.2.1")
    assert Settings().proxy_trusted_ips == ["192.0.2.1"]


def test_oracle_internal_suffixes_env_is_canonicalised(monkeypatch: pytest.MonkeyPatch) -> None:
    """A suffix typed without its leading dot or in mixed case must load in the
    same canonical form the DB identifier path produces (lowercase, leading dot).

    The sanitizer's suffix-FQDN regex embeds the suffix verbatim after a label
    that cannot end in ``.``, and its email/domain rules lowercase the value but
    not the suffix, so ``acme.example`` or ``.ACME.EXAMPLE`` silently matched
    nothing on every consumer that reads the raw settings tuple.
    """
    _setenv_required(monkeypatch)
    monkeypatch.setenv("ORACLE_INTERNAL_SUFFIXES", "acme.example, .ACME.Corp ,.lan,LAN, . ,")
    s = Settings()
    assert s.oracle_internal_suffixes == (".acme.example", ".acme.corp", ".lan")


def test_apply_to_settings_returns_only_applied_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """apply_to_settings reports which overrides actually took.

    A value that is type-correct but rejected by a field validator at assignment
    time is skipped silently (so a bad DB override never crashes startup). The
    return value lets POST /config/setting tell that silent skip from success and
    roll back instead of reporting ok on a value that never applied. Regression
    for FR-072.
    """
    from soc_ai.store.config_overrides import apply_to_settings

    _setenv_required(monkeypatch)
    s = Settings()
    applied = apply_to_settings(
        s,
        {
            "oracle_enabled": True,  # valid → applied
            "auto_ack_fp_threshold": 5.0,  # out of [0,1] → field validator rejects → skipped
        },
    )
    assert "oracle_enabled" in applied
    assert "auto_ack_fp_threshold" not in applied
    assert s.oracle_enabled is True


def test_a_rejected_override_leaves_the_previous_value_in_place(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected override was written onto the live settings anyway.

    ``validate_assignment`` runs the model validators AFTER the field has been
    set, and pydantic does not put the old value back when one of them raises.
    So the assignment "failed", the key was correctly reported as not applied,
    and the bad value was sitting on the singleton all the same.
    """
    from soc_ai.store.config_overrides import apply_to_settings

    _setenv_required(monkeypatch)
    monkeypatch.delenv("SO_SSH_HOST", raising=False)
    s = Settings()
    assert s.pcap_enabled is False, "fixture assumption"

    # Cross-field: PCAP without a sensor host is rejected by a model validator.
    applied = apply_to_settings(s, {"pcap_enabled": True})

    assert applied == []
    assert s.pcap_enabled is False, "the rejected value was written onto the live settings"


def test_a_rejected_override_does_not_brick_every_later_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The consequence, and the reason this was worth chasing.

    Every ``setattr`` re-runs every model validator, so once a rejected value is
    stuck on the object, the NEXT setting an operator saves is rejected too, and
    the message names the setting that is stuck rather than the one they were
    changing. One bad value bricked configuration on that instance and
    misdirected whoever tried to work out why.
    """
    from soc_ai.store.config_overrides import apply_to_settings

    _setenv_required(monkeypatch)
    monkeypatch.delenv("SO_SSH_HOST", raising=False)
    s = Settings()

    apply_to_settings(s, {"pcap_enabled": True})
    applied = apply_to_settings(s, {"oracle_enabled": True})

    assert applied == ["oracle_enabled"]
    assert s.oracle_enabled is True


def test_a_valid_override_still_applies_after_the_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control. The guard proves the assignment on a copy and then makes
    it for real, so a value that a cross-field validator ACCEPTS still lands. A
    guard that refused everything would satisfy both tests above and turn the
    console read-only.
    """
    from soc_ai.store.config_overrides import apply_to_settings

    _setenv_required(monkeypatch)
    monkeypatch.setenv("SO_SSH_HOST", "sensor.example.test")
    s = Settings()

    applied = apply_to_settings(s, {"pcap_enabled": True})

    assert applied == ["pcap_enabled"]
    assert s.pcap_enabled is True


# ---------------------------------------------------------------------------
# Self-consistency vote flag — verdict_consistency_samples
# ---------------------------------------------------------------------------


def test_verdict_consistency_samples_default_is_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """The vote ships OFF: samples=1 ⇒ single synthesis call, no vote,
    `inconclusive` never produced (byte-identical default behavior)."""
    _setenv_required(monkeypatch)
    assert Settings().verdict_consistency_samples == 1


def test_verdict_consistency_samples_valid_override(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("VERDICT_CONSISTENCY_SAMPLES", "3")
    assert Settings().verdict_consistency_samples == 3
    monkeypatch.setenv("VERDICT_CONSISTENCY_SAMPLES", "5")
    assert Settings().verdict_consistency_samples == 5


@pytest.mark.parametrize("bad", ["0", "6", "-1", "100"])
def test_verdict_consistency_samples_out_of_range_raises(
    monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("VERDICT_CONSISTENCY_SAMPLES", bad)
    with pytest.raises(ValidationError) as excinfo:
        Settings()
    assert "verdict_consistency_samples" in str(excinfo.value)


def test_verdict_consistency_samples_junk_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    _setenv_required(monkeypatch)
    monkeypatch.setenv("VERDICT_CONSISTENCY_SAMPLES", "three")
    with pytest.raises(ValidationError):
        Settings()


def test_verdict_consistency_samples_is_hot_whitelisted() -> None:
    """The config console can hot-apply the flag (int, bounded 1..5)."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    spec = WHITELIST_BY_KEY["verdict_consistency_samples"]
    assert spec.hot is True
    assert spec.type == "int"
    assert spec.min_value == 1
    assert spec.max_value == 5
    assert spec.secret is False
    assert spec.danger is False


def test_investigator_emits_report_defaults_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """The investigator writes the report by default. The environment can turn it off."""
    _setenv_required(monkeypatch)
    assert Settings().investigator_emits_report is True
    monkeypatch.setenv("INVESTIGATOR_EMITS_REPORT", "false")
    assert Settings().investigator_emits_report is False


def test_investigator_emits_report_is_hot_whitelisted() -> None:
    """The config console can hot-apply the flag, and the help says what it does."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    spec = WHITELIST_BY_KEY["investigator_emits_report"]
    assert spec.hot is True
    assert spec.type == "bool"
    assert spec.section == "Agent"
    assert spec.secret is False
    assert spec.danger is False
    assert spec.day1 is False
    assert "second synthesis call" in spec.help.lower()


def test_investigator_emits_report_hot_applies_through_the_overlay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stored override reaches the live Settings object."""
    from soc_ai.store.config_overrides import apply_to_settings

    _setenv_required(monkeypatch)
    s = Settings()
    assert s.investigator_emits_report is True
    applied = apply_to_settings(s, {"investigator_emits_report": False})
    assert "investigator_emits_report" in applied
    assert s.investigator_emits_report is False


def test_synth_first_flag_is_gone(settings_kratos: Settings) -> None:
    """The pipeline selector was deleted; Settings must reject the old field.

    Settings uses ``extra="ignore"``, so an unknown *init kwarg* is silently
    dropped rather than rejected — the deletion is asserted structurally
    instead: the field is gone from the model, and attribute assignment (the
    old test-suite idiom ``settings.synth_first_pipeline = True``) raises.
    """
    import pydantic

    assert "synth_first_pipeline" not in Settings.model_fields

    with pytest.raises(pydantic.ValidationError):
        settings_kratos.synth_first_pipeline = True


# ---------------------------------------------------------------------------
# Scaffolding knobs — investigator_retries + phase_d_max_rounds
# ---------------------------------------------------------------------------


def test_scaffolding_knobs_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Defaults preserve the pre-knob behavior exactly."""
    _setenv_required(monkeypatch)
    s = Settings()
    assert s.investigator_retries == 10  # current behavior preserved
    assert s.phase_d_max_rounds == 1  # current behavior preserved


def test_scaffolding_knobs_are_hot_whitelisted() -> None:
    """Both knobs are editable live in the admin config console."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    retries = WHITELIST_BY_KEY["investigator_retries"]
    assert retries.hot is True
    assert retries.type == "int"
    assert retries.min_value == 1
    assert retries.max_value == 20
    assert retries.section == "Agent"

    rounds = WHITELIST_BY_KEY["phase_d_max_rounds"]
    assert rounds.hot is True
    assert rounds.type == "int"
    assert rounds.min_value == 1
    assert rounds.max_value == 3
    assert rounds.section == "Agent"


# ---------------------------------------------------------------------------
# Host dossier — the self-refreshing asset-context builder
# ---------------------------------------------------------------------------

# key -> (SettingSpec.type, default, min_value, max_value). One table drives the
# defaults test, the whitelist test and the section test, so a knob added to
# Settings without a spec (or vice versa) fails here rather than rendering as an
# invisible, un-editable field in the config console.
_DOSSIER_KNOBS: dict[str, tuple[str, object, float | None, float | None]] = {
    "dossier_enabled": ("bool", True, None, None),
    "dossier_schedule_enabled": ("bool", False, None, None),
    "dossier_schedule_interval_hours": ("int", 24, 1, 168),
    "dossier_lookback_days": ("int", 14, 1, 90),
    "dossier_max_hosts_per_run": ("int", 200, 1, 5000),
    "dossier_max_hosts": ("int", 5000, 1, 100000),
    "dossier_min_events": ("int", 20, 1, 100000),
    "dossier_min_confidence": ("float", 0.6, 0.0, 1.0),
    "dossier_staleness_hours": ("int", 72, 1, 8760),
    "dossier_context_enabled": ("bool", True, None, None),
    "dossier_conflict_min_observations": ("int", 3, 1, 50),
    "dossier_conflict_prompt_interval_hours": ("int", 336, 0, 8760),
    "dossier_stale_address_days": ("int", 30, 1, 3650),
}


def test_dossier_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped defaults: builder on, timer off, 14-day baseline window."""
    _setenv_required(monkeypatch)
    s = Settings()
    for key, (_type, default, _lo, _hi) in _DOSSIER_KNOBS.items():
        assert getattr(s, key) == default, f"{key} default drifted"
    # The two that decide whether the network sweep runs at all on a fresh
    # install: the feature is available, but nothing sweeps until an operator
    # turns the timer on (the house pattern for every background job).
    assert s.dossier_enabled is True
    assert s.dossier_schedule_enabled is False


def test_dossier_settings_are_never_required() -> None:
    """No dossier knob is a required field.

    ``tests/conftest._base_settings_kwargs`` builds ``Settings`` from six kwargs;
    a required field here would raise a ValidationError in every fixture that
    constructs one, i.e. the whole suite, not just the dossier tests.
    """
    for key in _DOSSIER_KNOBS:
        field = Settings.model_fields[key]
        assert field.is_required() is False, f"{key} has no default"


def test_dossier_settings_are_hot_whitelisted() -> None:
    """Every dossier knob is admin-editable, live, non-secret, and bounded.

    ``hot=True`` is only a claim that ``apply_to_settings`` setattrs the
    singleton — the builder holds up its end by re-reading ``settings.*`` on
    every wake. It matters on prod because ``docker compose restart`` does not
    reload ``.env``: the config console is the reliable path to a knob change.
    """
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    for key, (type_, _default, lo, hi) in _DOSSIER_KNOBS.items():
        spec = WHITELIST_BY_KEY[key]
        assert spec.attr == key
        assert spec.type == type_
        assert spec.section == "Host dossier"
        assert spec.hot is True
        assert spec.secret is False, "a dossier knob is a threshold, never a credential"
        assert spec.danger is False
        assert spec.min_value == lo, f"{key} min bound"
        assert spec.max_value == hi, f"{key} max bound"


def test_dossier_section_is_rendered_and_parented() -> None:
    """The dossier section is in SECTION_ORDER *and* SECTION_PARENTS.

    ``get_config`` iterates SECTION_ORDER, not WHITELIST, so a section missing
    from it renders nothing at all — thirteen whitelisted knobs that no admin can
    reach. The parent map is the Config page's two-level nav.
    """
    from soc_ai.store.config_overrides import SECTION_ORDER, SECTION_PARENTS

    assert "Host dossier" in SECTION_ORDER
    assert SECTION_PARENTS["Host dossier"] == "Data & Enrichment"


def test_dossier_settings_coerce_from_form_strings() -> None:
    """Each dossier type coerces a representative raw form string."""
    from soc_ai.store import config_overrides as cfg

    samples: dict[str, tuple[str, object]] = {
        "dossier_enabled": ("true", True),
        "dossier_schedule_enabled": ("", False),  # unchecked checkbox → False
        "dossier_schedule_interval_hours": ("24", 24),
        "dossier_lookback_days": ("14", 14),
        "dossier_max_hosts_per_run": ("200", 200),
        "dossier_max_hosts": ("5000", 5000),
        "dossier_min_events": ("20", 20),
        "dossier_min_confidence": ("0.6", 0.6),
        "dossier_staleness_hours": ("72", 72),
        "dossier_context_enabled": ("on", True),
        "dossier_conflict_min_observations": ("3", 3),
        "dossier_conflict_prompt_interval_hours": ("336", 336),
        "dossier_stale_address_days": ("30", 30),
    }
    assert set(samples) == set(_DOSSIER_KNOBS)
    for key, (raw, expected) in samples.items():
        assert cfg.coerce(key, raw) == expected


def test_dossier_never_prompt_is_in_bounds_but_zero_hosts_is_not() -> None:
    """0 is a real setting for the prod interval and a typo everywhere else.

    ``dossier_conflict_prompt_interval_hours = 0`` means "never prod me about a
    disagreement" — an operator resolution, not a disabled feature. The host
    caps take 0 as what it is: a sweep that would silently build nothing.
    """
    from soc_ai.store.config_overrides import coerce

    assert coerce("dossier_conflict_prompt_interval_hours", "0") == 0
    with pytest.raises(ValueError):
        coerce("dossier_max_hosts_per_run", "0")
    with pytest.raises(ValueError):
        coerce("dossier_min_events", "0")
    # A min_value of 0 must still be ENFORCED, not read as "unbounded". -1 is
    # the plausible typo from an operator reaching for "never" the C way, and a
    # negative interval would make every elapsed-time check pass forever.
    with pytest.raises(ValueError):
        coerce("dossier_conflict_prompt_interval_hours", "-1")


def test_dossier_coerce_rejects_out_of_range() -> None:
    """Bounds reject the typo that would turn a knob into an outage.

    A confidence floor above 1.0 makes the resolver return "unknown" for every
    field forever — the dossier would exist, be built on schedule, and assert
    nothing.
    """
    from soc_ai.store.config_overrides import coerce

    with pytest.raises(ValueError):
        coerce("dossier_min_confidence", "1.5")
    with pytest.raises(ValueError):
        coerce("dossier_schedule_interval_hours", "0")
    with pytest.raises(ValueError):
        coerce("dossier_lookback_days", "365")


def test_dossier_env_vars_are_stripped_by_clean_env() -> None:
    """``DOSSIER_*`` is on the conftest strip list.

    ``Settings`` has no ``env_prefix``, so ``dossier_enabled`` reads
    ``DOSSIER_ENABLED`` from the ambient environment. Without the prefix on the
    strip list, an operator's exported knob on the dev box (or a CI runner
    variable) silently changes the defaults under every test that constructs a
    ``Settings`` — the failure mode the fixture exists to prevent.
    """
    from tests.conftest import _PREFIXES

    for key in _DOSSIER_KNOBS:
        assert key.upper().startswith(_PREFIXES), f"{key.upper()} would leak into Settings()"


# ---------------------------------------------------------------------------
# Dashboard general chat — the general_chat_enabled kill switch
# ---------------------------------------------------------------------------


def test_general_chat_enabled_defaults_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """The dashboard chat ships ON: it REPLACES the Ask box already on the
    landing screen, so defaulting it off would delete a shipped surface on
    upgrade. Nothing runs until an analyst types (idle cost is one GET), so an
    on-by-default agent here costs nothing on a quiet grid."""
    _setenv_required(monkeypatch)
    assert Settings().general_chat_enabled is True


def test_general_chat_enabled_is_a_hot_non_secret_toggle() -> None:
    """The kill switch has to be flippable while the box is misbehaving.

    hot=True: an operator whose model backend is saturated turns the landing-page
    agent off NOW, without a restart that would also drop every in-flight
    investigation. It carries no credential, so it is neither secret nor
    Danger-Zone, and it lives in a section GET /config actually serializes.
    """
    from soc_ai.store.config_overrides import SECTION_ORDER, WHITELIST_BY_KEY

    spec = WHITELIST_BY_KEY["general_chat_enabled"]
    assert spec.type == "bool"
    assert spec.hot is True
    assert spec.secret is False
    assert spec.danger is False
    assert spec.section in SECTION_ORDER


def test_general_chat_enabled_coerce_round_trips_from_the_console_form(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A console save is coerce() → apply_to_settings(), and an unchecked
    checkbox posts an EMPTY string, not "false" — the round trip is what proves
    turning the box off actually reaches ``settings``."""
    from soc_ai.store.config_overrides import apply_to_settings, coerce

    assert coerce("general_chat_enabled", "on") is True
    assert coerce("general_chat_enabled", "true") is True
    assert coerce("general_chat_enabled", "") is False  # unchecked checkbox

    _setenv_required(monkeypatch)
    s = Settings()
    applied = apply_to_settings(s, {"general_chat_enabled": coerce("general_chat_enabled", "")})
    assert "general_chat_enabled" in applied
    assert s.general_chat_enabled is False


async def test_about_reports_general_chat_enabled(settings_kratos: Settings) -> None:
    """GET /api/v1/about carries the flag so the SPA can HIDE the box.

    Without it the dashboard has no way to know the feature is off before it
    mounts, so it would render the box and issue a request the server is going
    to refuse — an error toast on the landing screen of a deployment that
    deliberately disabled the feature.
    """
    from soc_ai.api.webui.routes_meta import about

    settings_kratos.general_chat_enabled = False
    assert (await about(settings=settings_kratos)).general_chat_enabled is False

    settings_kratos.general_chat_enabled = True
    assert (await about(settings=settings_kratos)).general_chat_enabled is True


def test_catalog_hunt_rows_is_a_hot_bool_in_its_own_hunting_section(
    settings_kratos: Settings,
) -> None:
    """The setting restores the pre-1.5.0 hunt row for one release.

    Hot: the sweep reads it on each run, so a change takes effect on the next
    sweep with no restart. Off by default, so a new deployment gets the new
    behaviour and an old one opts back in.
    """
    from soc_ai.store.config_overrides import (
        SECTION_ORDER,
        SECTION_PARENTS,
        WHITELIST_BY_KEY,
        apply_to_settings,
        coerce,
    )

    spec = WHITELIST_BY_KEY["catalog_hunt_rows"]
    assert spec.type == "bool"
    assert spec.hot is True
    assert spec.secret is False and spec.danger is False
    assert spec.section == "Hunting"
    assert spec.label == "Record a hunt row for each analytic hit"
    assert spec.help.startswith("On, the analytic sweep writes a hunt row for each hit.")
    assert "Hunting" in SECTION_ORDER
    assert SECTION_PARENTS["Hunting"] == "Triage & Workflow"

    assert settings_kratos.catalog_hunt_rows is False
    assert "catalog_hunt_rows" in apply_to_settings(
        settings_kratos, {"catalog_hunt_rows": coerce("catalog_hunt_rows", "true")}
    )
    assert settings_kratos.catalog_hunt_rows is True


def test_lead_auto_hunt_is_on_and_hot(settings_kratos: Settings) -> None:
    """A lead that forms starts its own hunt, unless an operator turns it off.

    On by default. The design answers "should a lead not always be hunted?"
    with yes, so the default carries that answer. Hot, because the loop reads
    the setting on every wake.
    """
    from soc_ai.store.config_overrides import (
        SECTION_ORDER,
        WHITELIST_BY_KEY,
        apply_to_settings,
        coerce,
    )

    assert settings_kratos.lead_auto_hunt is True

    spec = WHITELIST_BY_KEY["lead_auto_hunt"]
    assert spec.type == "bool"
    assert spec.hot is True
    assert spec.secret is False and spec.danger is False
    assert spec.section == "Hunting" and "Hunting" in SECTION_ORDER
    assert spec.label == "A lead starts its own hunt"
    assert spec.help.startswith("A lead that has never had a hunt starts one when it forms")
    # The loop leaves four leads alone. The help named one of the four, so an
    # operator read a rule with three holes in it.
    for left_alone in ("dismissed", "reopened", "shadow", "no document"):
        assert left_alone in spec.help

    assert "lead_auto_hunt" in apply_to_settings(
        settings_kratos, {"lead_auto_hunt": coerce("lead_auto_hunt", "false")}
    )
    assert settings_kratos.lead_auto_hunt is False


def test_lead_auto_hunt_concurrency_defaults_to_two(settings_kratos: Settings) -> None:
    """How many lead hunts the loop runs at once. One is the floor, not zero.

    Zero stops every lead hunt through a number while the switch above still
    reads on. An operator who wants no lead hunts turns the switch off.
    """
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY, apply_to_settings, coerce

    assert settings_kratos.lead_auto_hunt_concurrency == 2

    spec = WHITELIST_BY_KEY["lead_auto_hunt_concurrency"]
    assert spec.type == "int"
    assert spec.hot is True
    assert spec.section == "Hunting"
    assert spec.min_value == 1
    assert spec.max_value is not None

    assert "lead_auto_hunt_concurrency" in apply_to_settings(
        settings_kratos,
        {"lead_auto_hunt_concurrency": coerce("lead_auto_hunt_concurrency", "4")},
    )
    assert settings_kratos.lead_auto_hunt_concurrency == 4
    with pytest.raises(ValueError):
        coerce("lead_auto_hunt_concurrency", "0")


def test_the_profile_sweep_is_on_and_hot(settings_kratos: Settings) -> None:
    """The profile sweep runs in the app, and it runs by default.

    The catalog sweep is off by default because it writes findings unattended.
    The profile sweep writes observations and raises nothing, and a deployment
    that records none has no hunting layer, so the default is the other way.
    Hot, because the loop reads the setting on every wake.
    """
    from soc_ai.store.config_overrides import (
        SECTION_ORDER,
        WHITELIST_BY_KEY,
        apply_to_settings,
        coerce,
    )

    assert settings_kratos.hunting_prior_sweep_enabled is True

    spec = WHITELIST_BY_KEY["hunting_prior_sweep_enabled"]
    assert spec.type == "bool"
    assert spec.hot is True
    assert spec.secret is False and spec.danger is False
    assert spec.section == "Hunting" and "Hunting" in SECTION_ORDER
    assert spec.label == "Run the profile sweep"
    assert spec.help.startswith("soc-ai compares each host with its own baseline")

    assert "hunting_prior_sweep_enabled" in apply_to_settings(
        settings_kratos,
        {"hunting_prior_sweep_enabled": coerce("hunting_prior_sweep_enabled", "false")},
    )
    assert settings_kratos.hunting_prior_sweep_enabled is False


def test_the_profile_sweep_interval_defaults_to_an_hour(settings_kratos: Settings) -> None:
    """One hour, the cadence the range timer has run since the lane shipped.

    The floor is 15 minutes. A sweep makes no model call, so the floor is far
    below the hour a scheduled hunt needs, and it is not zero: each sweep is
    several real aggregations per dimension against the analyst's grid.
    """
    from soc_ai.main import PRIOR_SWEEP_MIN_INTERVAL_MINUTES
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY, apply_to_settings, coerce

    assert settings_kratos.hunting_prior_sweep_interval_minutes == 60

    spec = WHITELIST_BY_KEY["hunting_prior_sweep_interval_minutes"]
    assert spec.type == "int"
    assert spec.hot is True
    assert spec.section == "Hunting"
    assert spec.min_value == 15
    assert spec.max_value is not None
    # One floor, stated in two places, so the console and the loop cannot
    # disagree about the smallest interval the product accepts.
    assert spec.min_value == PRIOR_SWEEP_MIN_INTERVAL_MINUTES

    assert "hunting_prior_sweep_interval_minutes" in apply_to_settings(
        settings_kratos,
        {
            "hunting_prior_sweep_interval_minutes": coerce(
                "hunting_prior_sweep_interval_minutes", "240"
            )
        },
    )
    assert settings_kratos.hunting_prior_sweep_interval_minutes == 240
    with pytest.raises(ValueError):
        coerce("hunting_prior_sweep_interval_minutes", "5")
