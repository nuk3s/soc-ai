# Security Policy

soc-ai is security tooling that runs with privileged access to a Security Onion
grid. The access covers Elasticsearch and the SOC API. When PCAP is on, it also
covers SSH to a sensor. A vulnerability here is a vulnerability in the SOC that
runs soc-ai. The maintainer treats reports accordingly.

## Supported versions

The latest release and the `main` branch receive security fixes. The releases
are on the releases page of this repository.

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report it privately via [GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository: Security, then Advisories, then Report a vulnerability.

Include the affected version or commit, a description, the steps to reproduce
the problem and the impact. The maintainer aims to acknowledge a report within a
few days. The maintainer also aims to ship a fix or mitigation as fast as the
severity warrants.

## Security model

soc-ai keeps the boundaries below. A regression against one of them counts as a
vulnerability. [docs/SAFETY_MODEL.md](../docs/SAFETY_MODEL.md) gives the detail.

- **OQL trust boundary.** soc-ai parses all query input of the analyst and of
  the model, and validates it against a field whitelist before the input
  reaches Elasticsearch.
- **Write approval.** The agent cannot run a write tool. The model only
  recommends an acknowledge, an escalate or a comment, and an analyst press
  starts each such write. Three writes to Security Onion run with no press:
  - The automatic acknowledge of a false positive. `AUTO_ACK_FP_ENABLED` turns
    it on, and the default is off.
  - The inherited acknowledge. Auto-triage acknowledges the alerts that inherit
    a false positive verdict. It needs `AUTO_ACK_FP_ENABLED` too.
  - The comment on the case of a campaign. It starts after an analyst opens the
    case, and no setting turns it off.

  Each write to Security Onion goes through the audited write path. soc-ai
  also writes its audit records to the Elasticsearch of the grid.
- **Egress.** With a local model, one egress path runs by default: the feed
  refresh of the install. The default answer of `setup.sh` runs one refresh of
  the public blocklists, and `./setup.sh --auto` runs it with no question. The
  refresh sends the abuse.ch key and nothing about the network. Each other path
  needs a setting of the operator. The paths are a cloud analyst model, the
  Oracle, the quality eval, the webhook and the reputation lookups. They are
  also the web search, the page read, the runbook retrieval, MISP, the release
  check and the feed refresh of the cron file. The table [Unattended writes and
  egress](../docs/SAFETY_MODEL.md#unattended-writes-and-egress) gives each path
  with its setting and its default.
- **Redaction for a cloud model.** `ANALYST_CLOUD_REDACTION` replaces internal
  identifiers before a payload goes to a cloud analyst model. It also removes
  each credential of captured traffic in a form that the mask knows, such as a
  cookie or an `Authorization` value. A marker with the length stays. The
  safety model lists the forms. Other forms leave as they are. Its strict mode,
  `ANALYST_REDACTION_FAIL_CLOSED`, blocks a payload in which the residue check
  finds an internal identifier. Both are off by default. `setup.sh` offers no cloud route in
  this release, so it turns on neither. The field list of the redaction is fixed, and a name in a field
  that it does not know leaves as it is.
- **Web search and page read.** soc-ai removes each internal name and address
  from a search query, and refuses a search with nothing external left. A
  public name of the alert stays, because it is the indicator. The
  page read refuses an internal host before any DNS query and removes each
  internal query parameter. These rules apply with the redaction on and off.
- **Oracle egress sanitization.** soc-ai replaces the internal identifiers that its
  rules find before it sends a case to the cloud second-opinion model. An
  independent gate can refuse the send. The Oracle is opt-in, and the default is
  `ORACLE_ENABLED=false`.

  The redactor replaces private IPs and MACs, FQDNs on an internal suffix and
  NetBIOS-shaped computer names. It replaces each value of a structured host or
  user field of a fixed list. It also replaces such a value where free text
  repeats it, and a user name in an explicit credential context, such as
  `user=jdoe` or `DOMAIN\jdoe`. Before the names, it removes each credential of
  captured traffic in a form that the mask knows, and keeps a marker with the
  length. The redactor then runs an independent residue sweep over the outbound
  bytes. It refuses the send if an internal-looking value survived.

  The redactor cannot find two types of name without help from the operator. One
  is an internal FQDN on a public-looking suffix, such as `dc01.ad.acme.com`,
  when no host field of the case names the domain.
  The other is a bare codename in free text, such as `WIN11-01` or
  `APPSERVER01`. Such a name has the same shape as the public threat
  infrastructure that the Oracle exists to reason about. For that reason, the
  redactor does not replace every such name. With the Oracle on, list the
  internal namespace so that the redactor finds these names:

  - `ORACLE_INTERNAL_SUFFIXES` holds the internal DNS suffixes, each with a
    leading dot, for example `.lan,.corp,.ad.acme.com`. The redactor replaces
    each FQDN that ends in one of them. The leading dot is the boundary, so
    `.acme.com` matches `dc01.acme.com` and does not match `notacme.com`.
  - `ORACLE_EXTRA_HOSTS` holds the bare internal host names and codenames with
    no suffix, for example `WIN11-01,APPSERVER01`.

  With the Oracle on and neither setting configured, the client logs one
  warning at the first adjudication. An operator who does not accept the risk
  of a miss can keep the Oracle off.
- **Secret handling.** soc-ai does not log a secret setting and never shows one
  in an API or console response. soc-ai encrypts the secrets of the config
  console at rest with Fernet.

## Deploying safely

See `docs/DEPLOYMENT.md` and `docs/SAFETY_MODEL.md`. Keep
`API_AUTH_REQUIRED=true`. Leave `CORS_ALLOW_ORIGINS` empty to scope it to the
Security Onion host. To allow other origins, set it to the origins that need the
API. Terminate TLS, or put soc-ai behind a trusted reverse proxy. Bind to
loopback or to the trusted LAN. Do not bind to a public interface.

## Public demo

The public demo runs with `SOC_AI_DEMO` on and holds sample data only. With
`SOC_AI_DEMO_COPIES` above 0, the public demo gives each visitor a private copy of the
sample data. With 0, it has no copies. It then replays recorded investigations, opens a
sample hunt, and gives recorded chat answers. It refuses each other action.

The demo is no security boundary for real data. Do not connect the demo to a real grid.
The [safety model](../docs/SAFETY_MODEL.md#public-demo) gives the detail.
