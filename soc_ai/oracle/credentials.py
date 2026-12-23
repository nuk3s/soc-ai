"""Mask the credentials of captured traffic before a payload reaches a cloud model.

An alert or a tool result can hold captured traffic: a cleartext HTTP login, a
``Cookie`` header, a URL with ``user:pass@``, a form body with ``password=``,
an FTP ``PASS`` command or an API key. The identifier redaction replaces names
and addresses only, so these values went to the cloud model as they were
(finding P16b of review 3).

:func:`mask_credentials` replaces each such value with
``[credential removed, N characters]``. The marker keeps the fact that a
credential was there, and its length, because the analyst needs both: a
cleartext password on the wire is itself the finding of many alerts. The model
no longer reads the value, so it cannot judge the strength of a password,
decode a Basic header or compare two cookies. That is the cost.

The rules are narrow on purpose. A value is masked when a credential key, a
credential header at the start of a line, a login command, a password switch
of a known tool or a known key shape marks it. A field name, a user name and
prose that mentions a password or a header stay as they are. Other forms
leave as they are.

A value that holds the mark of an exploit (a JNDI lookup, a Shellshock
function, a SQL injection, a URL) stays: it is the evidence of the alert, and
the model must read its host. In a Cookie header, the other pairs still leave.

This module has no state. The analyst egress guard and the Oracle case pass
call it on each payload, before the identifier pass.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote_plus

# The marker that replaces a value. The length tells the analyst what was
# there; the value itself never leaves.
MARKER_PREFIX = "[credential removed, "


def marker(value: str) -> str:
    """The marker that replaces *value*."""
    n = len(value)
    return f"{MARKER_PREFIX}{n} character{'s' if n != 1 else ''}]"


# Headers whose whole value is a credential.
_SECRET_HEADERS: frozenset[str] = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-amz-security-token",
    }
)
# A custom header that carries a credential: ``X-Vault-Token``,
# ``X-Goog-Api-Key``, ``X-Auth-Secret``.
_CRED_HEADER_PATTERN = (
    r"(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|Api-Key"
    r"|X-[A-Za-z0-9-]{0,40}?(?:Token|Key|Secret|Password|Auth))"
)
_SECRET_HEADER_NAME_RE = re.compile(rf"^{_CRED_HEADER_PATTERN}$", re.IGNORECASE)


def _is_secret_header(name: str) -> bool:
    low = name.strip().lower()
    return low in _SECRET_HEADERS or bool(_SECRET_HEADER_NAME_RE.match(low))


# ``newPassword``, ``passwordConfirm``, ``password2``: a password in a form.
_PW_KEY_PATTERN = (
    r"(?:new|old|current|confirm|user|login|admin|db|account)?(?:password|passwd)"
    r"(?:[_-]?(?:confirm(?:ation)?|again|repeat|verify|new|old|[12]))?"
)

# Dict keys whose string value is a credential, matched on the last key of the
# path, without case. ``rdp.cookie`` is the user name of an RDP client, so the
# key ``cookie`` counts only outside ``rdp``.
_SECRET_KEY_RE = re.compile(
    r"^(?:.*[_.-])?(?:" + _PW_KEY_PATTERN + r"|passphrase|pwd|pass|pw|secret|client_secret"
    r"|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token"
    r"|private[_-]?key|secret[_-]?key|access[_-]?key|community"
    r"|cookie|set[_-]cookie|authorization|proxy[_-]authorization)$",
    re.IGNORECASE,
)
_NOT_SECRET_PATHS: frozenset[str] = frozenset({"rdp.cookie"})

# The FTP command that carries the password in its argument.
_PASS_COMMANDS: frozenset[str] = frozenset({"pass"})
_COMMAND_ARG_KEYS: tuple[str, ...] = ("command_data", "arg", "argument", "args")

# Not a value: the marker itself, a label, an empty value, a dash.
_SKIP_VALUE_RE = re.compile(r"^(?:\[credential removed|(?:USER|HOST|IP|MAC|EMAIL)_\d+$|-?$)")

# The mark of an exploit in a value: a JNDI or a template lookup, a Shellshock
# function, a quote before OR, AND or UNION, a URL, a script tag, a path that
# climbs, a shell command after a separator. Such a value is the evidence of
# the alert, so it stays (review of P16b, R5). A value of ``name=value`` pairs,
# such as a Cookie header, keeps the pair with the mark, and each other pair
# value leaves.
_EXPLOIT_RE = re.compile(
    r"\$\{|\(\)\s*\{|['\"`]\s*(?:or|and|union)\b|\bunion\b[\s\S]{0,20}\bselect\b"
    r"|[A-Za-z][A-Za-z0-9+.-]{1,15}://|<\s*script|\.\./|\.\.\\"
    r"|[;|&`]\s*(?:wget|curl|bash|sh|nc|powershell|cmd)\b",
    re.IGNORECASE,
)
_PAIR_RE = re.compile(r"(?P<lead>\s*[^=;\s]{1,128}=)(?P<val>[^;]*)")


def _has_exploit(value: str) -> bool:
    if _EXPLOIT_RE.search(value):
        return True
    try:
        decoded = unquote_plus(value)
    except (TypeError, ValueError):
        return False
    return decoded != value and bool(_EXPLOIT_RE.search(decoded))


def _mask_value(value: str) -> str:
    """The marker for *value*, or *value* with the exploit part kept."""
    if not _has_exploit(value):
        return marker(value)
    if ";" not in value or "=" not in value:
        return value
    parts = []
    for part in value.split(";"):
        m = _PAIR_RE.fullmatch(part)
        if m is None or _has_exploit(m.group("val")) or not m.group("val").strip():
            parts.append(part)
        else:
            parts.append(m.group("lead") + marker(m.group("val")))
    return ";".join(parts)


# The end of a line: a CR, an LF, or the escaped form of a JSON text.
_EOL = r"(?:\r?\n|(?:\\r)?\\n)"
# The start of a line, the same forms.
_SOL = r"(?:^|(?<=[\r\n])|(?<=\\n)|(?<=\\r))"
# A value that runs to the end of the line.
_LINE_VAL = r"(?P<val>(?![\"']?\[credential)[^\r\n\"']+?)(?=\\r|\\n|[\r\n\"']|$)"

# ``Header: value`` up to the end of the line or a quote, at the start of a
# line of a raw request, or after ``-H`` of curl. Prose that names a header in
# the middle of a line (``carry an Authorization: header``) stays.
_HEADER_RE = re.compile(
    r"(?P<key>(?:^|(?<=[\r\n])|(?<=\\n)|(?<=\\r)|(?<=-H )|(?<=-H [\"'])|(?<=--header )"
    r"|(?<=--header [\"'])|(?<=^[\"'])|(?<=[\r\n][\"']))[ \t]*"
    + _CRED_HEADER_PATTERN
    + r"[ \t]*:[ \t]*"
    r"(?!(?:[A-Za-z0-9-]{1,20}[ \t]+)?\[credential)"
    r"(?:(?:Basic|Bearer|Digest|NTLM|Negotiate|Token|AWS4-HMAC-SHA256)[ \t]+)?)"
    r"(?P<val>(?!\[credential removed)[^\s\"'][^\r\n\"']*?)(?=\\r|\\n|[\r\n\"']|$)",
    re.IGNORECASE | re.MULTILINE,
)

# ``"Authorization": "value"`` in a JSON text that the guard did not open.
_JSON_HEADER_RE = re.compile(
    r"(?P<key>\\?[\"']" + _CRED_HEADER_PATTERN + r"\\?[\"'][ \t]*:[ \t]*\\?[\"'])"
    r"(?P<val>(?!\[credential)(?:[^\"'\r\n\\]|\\(?![\"']))+)(?=\\?[\"'])",
    re.IGNORECASE,
)

# URL userinfo: ``scheme://user:pass@host``. The user stays.
_URL_USERINFO_RE = re.compile(
    r"(?P<key>(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]{0,30}://[^\s/:@\"'<>]{1,256}:)(?P<val>(?!\[credential)[^\s/@\"'<>]+)(?=@)"
)

_KEY_WORDS = (
    _PW_KEY_PATTERN + r"|passphrase|pwd|pass|secret|client_secret"
    r"|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token"
    r"|secret[_-]?key|access[_-]?key|private[_-]?key|token"
)

# ``key=value`` in a query string, a form body or a command line. The value
# ends at ``&``, white space or a quote.
_KV_RE = re.compile(
    r"(?P<key>(?<![\w-])(?:[\w-]{0,40}[_-])?(?:" + _KEY_WORDS + r")[ \t]*=[ \t]*)"
    r"(?P<val>(?!\[credential)[^&\s\"'<>;,]+)",
    re.IGNORECASE,
)

# ``authorization=Bearer abc`` and ``cookie=...`` in a log line.
_AUTH_KV_RE = re.compile(
    r"(?P<key>(?<![\w-])(?:authorization|proxy-authorization)[ \t]*=[ \t]*"
    r"(?!(?:[A-Za-z0-9-]{1,20}[ \t]+)?\[credential)"
    r"(?:(?:Basic|Bearer|Digest|NTLM|Negotiate|Token)[ \t]+)?)"
    r"(?P<val>(?!\[credential)[^&\s\"'<>;,]+)",
    re.IGNORECASE,
)

# A query parameter that carries a credential in a URL: ``?key=``, ``&sig=``,
# ``?code=`` of OAuth and ``;jsessionid=``. Only after ``?``, ``&`` or ``;``,
# so ``exit code=1`` in prose stays.
_URL_PARAM_RE = re.compile(
    r"(?P<key>[?&;](?:key|sig|signature|code|jsessionid|phpsessid|sessionid|session_id|sid"
    r"|auth|x-amz-signature|x-amz-credential|x-amz-security-token)=)"
    r"(?P<val>(?!\[credential)[^&\s\"'<>#;]+)",
    re.IGNORECASE,
)

# ``"password": "value"`` in a JSON or a YAML text that the guard did not open.
_JSON_KV_RE = re.compile(
    r"(?P<key>(?<![\w-])\\?[\"']?(?:[\w-]{0,40}[_-])?(?:"
    + _PW_KEY_PATTERN
    + r"|passphrase|pwd|pass"
    r"|pw|secret|client_secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token"
    r"|auth[_-]?token|session[_-]?token|secret[_-]?key|private[_-]?key)"
    r"\\?[\"']?[ \t]*:[ \t]*\\?[\"'])"
    r"(?P<val>(?!\[credential)(?:[^\"'\r\n\\]|\\(?![\"']))+)(?=\\?[\"'])",
    re.IGNORECASE,
)

# ``Password: hunter2`` at the start of a line: a telnet prompt, a YAML file.
# The value is one token to the end of the line, so a line of prose such as
# ``password: the account was sprayed`` stays.
_LINE_PASSWORD_RE = re.compile(
    r"(?P<key>" + _SOL + r"[ \t]*(?:password|passwd|passphrase|pass|pwd|pw)[ \t]*:[ \t]*)"
    r"(?P<val>(?![\"']?\[credential)[^\s\"']+)(?=[ \t]*(?:\\r|\\n|[\r\n]|$))",
    re.IGNORECASE | re.MULTILINE,
)

# The cleartext login commands of FTP, POP3, IMAP and SMTP at the start of a
# line: ``PASS hunter2``, ``a001 LOGIN jdoe hunter2``, ``AUTH PLAIN <base64>``.
_PASS_LINE_RE = re.compile(r"(?P<key>" + _SOL + r"[ \t]*PASS[ \t]+)" + _LINE_VAL, re.MULTILINE)
_IMAP_LOGIN_RE = re.compile(
    r"(?P<key>" + _SOL + r"[ \t]*[A-Za-z]{0,4}\d{1,6}[ \t]+LOGIN[ \t]+[^\s\"']+[ \t]+)" + _LINE_VAL,
    re.IGNORECASE | re.MULTILINE,
)
_AUTH_PLAIN_RE = re.compile(
    r"(?P<key>"
    + _SOL
    + r"[ \t]*(?:[A-Za-z]{0,4}\d{1,6}[ \t]+)?(?:AUTH|AUTHENTICATE)[ \t]+PLAIN[ \t]+)"
    r"(?P<val>(?!\[credential)[A-Za-z0-9+/=]{4,})",
    re.IGNORECASE | re.MULTILINE,
)

# A field of a multipart form body: ``name="password"``, the part headers, an
# empty line, then the value.
_MULTIPART_RE = re.compile(
    r"(?P<key>\bname=[\"']?(?:[\w-]{0,40}[_-])?(?:password|passwd|passphrase|pwd|pass|pw|secret|token)"
    r"[\"']?[^\r\n\\]{0,200}"
    + _EOL
    + r"(?:[A-Za-z-]{1,40}:[^\r\n\\]{0,200}"
    + _EOL
    + r"){0,4}"
    + _EOL
    + r")"
    + _LINE_VAL,
    re.IGNORECASE,
)

# A password on a command line: ``--password x``, ``-p x`` of sshpass,
# ``-pX`` of mysql, and the password after ``/user:NAME`` of ``net use``.
_FLAG_RE = re.compile(
    r"(?P<key>(?<![\w-])--(?:[\w-]{0,40}-)?(?:password|passwd|secret|token|api-key|apikey)[ \t]+)"
    r"(?P<val>(?!\[credential)[^\s\"'-][^\s\"']*)",
    re.IGNORECASE,
)
_SSHPASS_RE = re.compile(r"(?P<key>\bsshpass[ \t]+-p[ \t]*)(?P<val>(?!\[credential)[^\s\"']+)")
_MYSQL_RE = re.compile(
    r"(?P<key>\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\r\n|;&]{0,200}?[ \t]-p)"
    r"(?P<val>(?!\[credential)[^\s\"']+)"
)
_NET_USE_RE = re.compile(
    r"(?P<key>\bnet(?:\.exe)?[ \t]+use\b[^\r\n|;&]{0,200}?/u(?:ser)?:[^\s]{1,128}[ \t]+)"
    r"(?P<val>(?!\[credential)(?!/)[^\s\"']+)",
    re.IGNORECASE,
)
# ``net user NAME PASSWORD /add``.
_NET_USER_RE = re.compile(
    r"(?P<key>\bnet1?(?:\.exe)?[ \t]+user[ \t]+(?:\"[^\"\r\n]{1,128}\"|[^\s/\"]{1,128})[ \t]+)"
    r"(?P<val>(?!\[credential)(?![/*])[^\s\"']+)",
    re.IGNORECASE,
)
# ``curl -u jdoe:hunter2``: the user stays.
_CURL_USER_RE = re.compile(
    r"(?P<key>\bcurl\b[^\r\n|;&]{0,300}?[ \t](?:-u|--user)[ \t]*[\"']?[^\s:\"']{1,128}:)"
    r"(?P<val>(?!\[credential)[^\s\"']+)"
)
# ``secretsdump.py CORP/jdoe:hunter2@10.0.0.5`` of impacket: the user stays.
_IMPACKET_RE = re.compile(
    r"(?P<key>\b(?:impacket-[\w-]{1,40}|[\w-]{1,40}\.py)\b[^\r\n|;&]{0,200}?[ \t][\"']?"
    r"(?:[\w.-]{1,128}/)?[^\s:/@\"']{1,128}:)"
    r"(?P<val>(?!\[credential)[^\s@\"']+)(?=@)"
)
# ``smbclient -U jdoe%hunter2``: the user stays.
_SMB_USER_RE = re.compile(
    r"(?P<key>\b(?:smbclient|rpcclient|smbmap|smbcacls|winexe|net)\b[^\r\n|;&]{0,200}?"
    r"(?:-U|--user(?:=|[ \t]+))[ \t]*[\"']?[^\s%\"']{1,128}%)"
    r"(?P<val>(?!\[credential)[^\s\"']+)"
)
# A Windows switch with a colon: ``/password:``, ``/p:``, ``/pass:`` of
# wmic, xfreerdp and cmdkey, and ``/ntlm:``, ``/rc4:``, ``/aes256:`` of
# mimikatz and Rubeus.
_WIN_SWITCH_RE = re.compile(
    r"(?P<key>(?<![\w/:.])/(?:password|passwd|pass|pwd|p|rp|ntlm|rc4|aes128|aes256)[ \t]*:)"
    r"(?P<val>(?!\[credential)[^\s\"']+)",
    re.IGNORECASE,
)
# ``schtasks ... /rp PASSWORD`` and ``/p PASSWORD``.
_SCHTASKS_RE = re.compile(
    r"(?P<key>\bschtasks(?:\.exe)?\b[^\r\n|&]{0,300}?[ \t]/r?p[ \t]+)"
    r"(?P<val>(?!\[credential)(?!/)[^\s\"']+)",
    re.IGNORECASE,
)
# ``-p PASSWORD`` of the tools that take a password there.
_TOOL_P_RE = re.compile(
    r"(?P<key>\b(?:psexec(?:64)?|paexec|crackmapexec|cme|nxc|netexec|evil-winrm|hydra|medusa"
    r"|rdesktop)(?:\.exe|\.py)?\b[^\r\n|;&]{0,200}?[ \t]-p[ \t]+)"
    r"(?P<val>(?!\[credential)(?!-)[^\s\"']+)",
    re.IGNORECASE,
)

# ``snmpwalk -c COMMUNITY``, ``ldapsearch -w PASSWORD`` and
# ``ConvertTo-SecureString "PASSWORD" -AsPlainText``.
_SNMP_RE = re.compile(
    r"(?P<key>\bsnmp(?:walk|get|getnext|set|bulkwalk|bulkget|table|cmd)?\b"
    r"[^\r\n|;&]{0,200}?[ \t]-c[ \t]*)"
    r"(?P<val>(?!\[credential)(?!-)[^\s\"']+)"
)
_LDAP_RE = re.compile(
    r"(?P<key>\bldap(?:search|modify|add|delete|whoami|passwd|compare|modrdn)\b[^\r\n|;&]{0,200}?"
    r"[ \t]-w[ \t]*)(?P<val>(?!\[credential)(?!-)[^\s\"']+)"
)
_SECURESTRING_RE = re.compile(
    r"(?P<key>\bConvertTo-SecureString[ \t]+(?:-String[ \t]+)?[\"'])"
    r"(?P<val>(?!\[credential)[^\"'\r\n]+)(?=[\"'][ \t]+-AsPlainText)",
    re.IGNORECASE,
)

# A private key block in PEM form. The body leaves; the two lines stay.
_PEM_RE = re.compile(
    r"(?P<key>-----BEGIN (?P<kind>[A-Z0-9 ]{0,20})PRIVATE KEY-----)"
    r"(?P<val>(?!\[credential)[\s\S]{1,20000}?)(?=-----END (?P=kind)PRIVATE KEY-----)"
)

# Key shapes that are a credential wherever they stand.
_KEY_SHAPE_RE = re.compile(
    r"(?<![\w-])(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"  # AWS access key id
    r"|gh[pousr]_[A-Za-z0-9]{30,}"  # GitHub token
    r"|github_pat_[A-Za-z0-9_]{40,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"  # Slack token
    r"|sk-[A-Za-z0-9_-]{20,}"  # API secret key of several providers
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"  # Stripe
    r"|AIza[0-9A-Za-z_-]{35}"  # Google API key
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"  # JWT
    r")(?![\w-])"
)


def _sub(m: re.Match[str]) -> str:
    return m.group("key") + _mask_value(m.group("val"))


def _sub_always(m: re.Match[str]) -> str:
    return m.group("key") + marker(m.group("val"))


# The text rules in the order they run. A rule never masks a marker again.
_TEXT_RULES: tuple[tuple[re.Pattern[str], Any], ...] = (
    (_PEM_RE, _sub_always),
    (_HEADER_RE, _sub),
    (_JSON_HEADER_RE, _sub),
    (_URL_USERINFO_RE, _sub),
    (_JSON_KV_RE, _sub),
    (_KV_RE, _sub),
    (_AUTH_KV_RE, _sub),
    (_URL_PARAM_RE, _sub),
    (_LINE_PASSWORD_RE, _sub),
    (_PASS_LINE_RE, _sub),
    (_IMAP_LOGIN_RE, _sub),
    (_AUTH_PLAIN_RE, _sub_always),
    (_MULTIPART_RE, _sub),
    (_FLAG_RE, _sub),
    (_SSHPASS_RE, _sub),
    (_MYSQL_RE, _sub),
    (_NET_USE_RE, _sub),
    (_NET_USER_RE, _sub),
    (_CURL_USER_RE, _sub),
    (_IMPACKET_RE, _sub),
    (_SMB_USER_RE, _sub),
    (_WIN_SWITCH_RE, _sub),
    (_SCHTASKS_RE, _sub),
    (_TOOL_P_RE, _sub),
    (_SNMP_RE, _sub),
    (_LDAP_RE, _sub),
    (_SECURESTRING_RE, _sub),
)


def mask_text(text: str) -> str:
    """*text* with each credential value replaced by its marker. Idempotent."""
    if not text or not isinstance(text, str):
        return text
    out = text
    for rule, repl in _TEXT_RULES:
        out = rule.sub(repl, out)
    return _KEY_SHAPE_RE.sub(lambda m: marker(m.group(0)), out)


def _masked_value(value: Any) -> Any:
    if isinstance(value, str) and not _SKIP_VALUE_RE.match(value.strip()):
        return _mask_value(value)
    if isinstance(value, list):
        return [_masked_value(v) for v in value]
    if isinstance(value, dict):
        # ``{"password": {"value": ...}}``: each string under the key leaves.
        return {k: _masked_value(v) for k, v in value.items()}
    return value


def mask_credentials(obj: Any, _path: str = "") -> Any:
    """A copy of *obj* with each credential masked: by key, by header pair and in text.

    Walks dicts, lists and tuples. A dict key that names a credential masks
    each string under it. A pair ``{"name": "Cookie", "value": ...}`` or
    ``{"name": "password", "value": ...}`` masks the value. An FTP ``PASS``
    command masks its argument. Every other string takes the text rules of
    :func:`mask_text`. A value with the mark of an exploit stays, see
    :data:`_EXPLOIT_RE`.
    """
    if isinstance(obj, str):
        return mask_text(obj)
    if isinstance(obj, dict):
        header = obj.get("name")
        secret_pair = (
            isinstance(header, str)
            and (_is_secret_header(header) or bool(_SECRET_KEY_RE.match(header.strip())))
            and "value" in obj
        )
        command = obj.get("command")
        pass_command = isinstance(command, str) and command.strip().lower() in _PASS_COMMANDS
        out: dict[Any, Any] = {}
        for key, value in obj.items():
            path = f"{_path}.{key}" if _path else str(key)
            if (
                (secret_pair and key == "value")
                or (pass_command and key in _COMMAND_ARG_KEYS)
                or (
                    isinstance(key, str)
                    and _SECRET_KEY_RE.match(key)
                    and not any(path.endswith(p) for p in _NOT_SECRET_PATHS)
                    and isinstance(value, (str, list, dict))
                )
            ):
                out[key] = _masked_value(value)
            else:
                out[key] = mask_credentials(value, path)
        return out
    if isinstance(obj, list):
        return [mask_credentials(v, _path) for v in obj]
    if isinstance(obj, tuple):
        return tuple(mask_credentials(v, _path) for v in obj)
    return obj


__all__ = ["MARKER_PREFIX", "marker", "mask_credentials", "mask_text"]
