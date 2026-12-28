#!/usr/bin/env bash
#
# soc-ai guided installer — get from a fresh box to a running triage console.
#
#   Interactive (default):   ./setup.sh
#   Automated from a file:    cp setup.conf.example setup.conf   # then edit it
#                             ./setup.sh --auto
#   Automated, named file:    ./setup.sh --auto myhost.conf
#   Pre-seed interactive:     ./setup.sh --config myhost.conf
#   Prebuilt image (no build): ./setup.sh --prebuilt   # pulls ghcr.io/nuk3s/soc-ai
#   Test/CI mode:              ./setup.sh --auto --env-only   # write .env, then stop
#
# It installs Docker if missing, collects connection settings (validating them
# before the build), generates the encryption key + admin password + a TLS cert,
# writes .env, asks for an HTTPS domain (blank = self-signed on 8443), brings
# the stack up, seeds enrichment, and prints the URL + login.
# Re-running is safe.
set -euo pipefail
cd "$(dirname "$0")"

# ── args ──────────────────────────────────────────────────────────────────────
AUTO=0; CONF=""; SHOW_HELP=0; PREBUILT=0; ENVONLY=0
DEFAULT_CONF="setup.conf"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -a|--auto|-y|--yes) AUTO=1 ;;
    -c|--config|--file) CONF="${2:-}"; shift ;;
    -p|--prebuilt) PREBUILT=1 ;;
    -h|--help) SHOW_HELP=1 ;;
    --env-only) ENVONLY=1 ;;
    *.conf|*.txt|*.env) CONF="$1" ;;     # bare filename → config file
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

if [[ $SHOW_HELP -eq 1 ]]; then
  sed -n '3,16p' "$0" | sed 's/^#\s\{0,1\}//; s/^#$//'
  exit 0
fi

# ── pretty output ─────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; N=$'\e[0m'
else B=''; G=''; Y=''; R=''; C=''; N=''; fi
info(){ printf '%s %s\n' "${C}›${N}" "$*"; }
ok(){   printf '%s %s\n' "${G}✓${N}" "$*"; }
warn(){ printf '%s %s\n' "${Y}!${N}" "$*"; }
die(){  printf '%s %s\n' "${R}✗${N}" "$*" >&2; exit 1; }
hr(){ printf '%s\n' "────────────────────────────────────────────────────────────"; }

genfernet(){ head -c32 /dev/urandom | base64 | tr '+/' '-_'; }   # 44-char urlsafe = valid Fernet key
genpw(){ openssl rand -base64 15 2>/dev/null | tr -d '/+=' || head -c12 /dev/urandom | base64 | tr -d '/+='; }
# y or n for a boolean setting: $1 is its name, $2 its value. It takes each form
# that soc-ai reads (pydantic: true, t, 1, on, y, yes and their opposites, in any
# case) and stops on any other value. Before, True or 1 read as false, which
# turned off a TLS check or the API login with no message. Call it in a plain
# assignment, so that set -e ends the script when it stops.
b2yn(){ case ${2,,} in
    true|t|1|on|y|yes) echo y ;;
    false|f|0|off|n|no|'') echo n ;;
    *) die "$1 must be true or false. The value is '$2'." ;;
  esac; }
trim(){ local s=$1; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }

# The managed .env block writes every free-text value single-quoted — the one
# form compose's env_file parser and python-dotenv both read literally (left
# bare, `$name` expands and ` #` starts a comment, so a password like `pa$sw #x`
# reached the container as `pa` seconds after the grid check passed with the
# real one). Neither parser has a portable escape for a single quote inside
# single quotes, and compose rejects the whole file on a trailing backslash, so
# a value carrying either is refused up front instead of written in a shape
# that reads back as something else.
envsafe(){ local name v
  for name in "$@"; do v=${!name:-}
    if [[ $v == *\'* || $v == *\\* || $v == *$'\n'* ]]; then
      die "$name contains a single quote, a backslash or a newline. .env cannot carry that value reliably. Choose another value."
    fi
  done
}

# Last-wins read of one key from .env, quotes stripped. The managed block is
# APPENDED after .env.example's own defaults, so the file carries duplicate
# keys and dotenv takes the last one; a first-match read returns the placeholder.
# A hand-set line can carry spaces, `export` or a comment after the value. The
# read drops them as compose does: a reconfigure writes the value back, and a
# comment inside CONFIG_SECRET_KEY would be a different key.
env_readback(){ local v
  v=$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" .env 2>/dev/null \
    | tail -1 | cut -d= -f2- | tr -d '\r') || true
  case $(trim "$v") in
    \'*\'*) v=${v#*\'}; v=${v%%\'*} ;;
    \"*\"*) v=${v#*\"}; v=${v%%\"*} ;;
    *) v=$(trim "${v%%[[:space:]]#*}") ;;
  esac
  printf '%s' "$v"
}

# Add one name to the COMPOSE_PROFILES list in .env and keep the others.
# scripts/tls-proxy.sh adds and removes "proxy" in the same list. The line
# goes after the managed block, so a later run keeps it.
add_compose_profile(){ local name=$1 cur out="" p parts=()
  cur=$(env_readback COMPOSE_PROFILES)
  IFS=',' read -ra parts <<< "$cur" || true
  for p in "${parts[@]}"; do
    p=${p//[[:space:]]/}
    [[ -z $p || $p == "$name" ]] && continue
    out+="${out:+,}$p"
  done
  sed -i '/^[[:space:]]*COMPOSE_PROFILES=/d' .env
  printf 'COMPOSE_PROFILES=%s\n' "${out:+$out,}$name" >> .env
}

# uvicorn opens the TLS key inside the container as uid 1000 (Dockerfile: USER
# soc-ai) through a read-only bind mount that carries no ACLs, so the host file
# must be readable by that uid through plain owner/group/other bits. openssl
# writes it 0600 owned by whoever runs setup.sh — fine when that is uid 1000
# (usually the first Linux user), but `sudo ./setup.sh` or a second admin
# account leaves a key the container cannot open: uvicorn dies on
# PermissionError, the container restart-loops, and the only hint is buried in
# `docker compose logs`. Hand the group to gid 1000 and keep the key
# group-readable when we may; otherwise 0644, as docker-compose.yml's mounts
# note asks for.
key_readable_by_container(){ local u g m
  read -r u g m < <(stat -c '%u %g %a' certs/key.pem 2>/dev/null) || return 1
  [[ -n ${m:-} ]] || return 1
  (( 8#$m & 4 )) && return 0
  [[ $u == 1000 ]] && (( 8#$m & 256 )) && return 0
  [[ $g == 1000 ]] && (( 8#$m & 32 )) && return 0
  return 1
}
make_key_readable(){
  if { [[ $(id -u) -eq 1000 ]] || chgrp 1000 certs/key.pem 2>/dev/null; } \
     && chmod 640 certs/key.pem 2>/dev/null; then return 0; fi
  warn "certs/key.pem must be readable by the container's uid 1000. Relaxing it to 0644. See the mounts note in docker-compose.yml."
  chmod 644 certs/key.pem 2>/dev/null \
    || warn "  could not change certs/key.pem. Make it readable by uid 1000 before the container starts."
}

# Load a KEY=value config file. Only sets vars that aren't already in the
# environment, so an explicit `FOO=bar ./setup.sh` still wins over the file.
load_conf(){ local f=$1 line k v
  [[ -r $f ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line == *=* ]] || continue
    k=$(trim "${line%%=*}"); v=${line#*=}
    [[ -n $k ]] || continue
    # Checked before the ${!k+x} test below: an indirect expansion of a name
    # bash can't hold (`export KEY=…`, a hyphen, a space) aborts the whole run
    # with bash's own one-line error and neither the file nor the line named.
    [[ $k =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "$f: invalid key '$k'. Expected KEY=value."
    # An unquoted value ends at the first whitespace-then-#, the way dotenv and
    # compose read the .env this feeds — setup.conf.example annotates its lines
    # that way, and a comment carried into the value flipped API_AUTH_REQUIRED
    # and LITELLM_VERIFY_SSL to "not true" and made the comment text the Fernet
    # key. A quoted value is taken whole (quotes stripped), so it can hold ` #`.
    # Stripped on the raw text before trim(): a line that is only an annotation
    # (`ES_HOSTS=      # blank = …`) would otherwise trim to a value starting `#`.
    [[ $(trim "$v") == [\"\']* ]] || v=${v%%[[:space:]]#*}
    v=$(trim "$v")
    [[ $v == \"*\" && $v == *\" ]] && v=${v:1:-1}
    [[ $v == \'*\' && $v == *\' ]] && v=${v:1:-1}
    [[ -z ${!k+x} ]] && export "$k=$v"
  done < "$f"
  return 0
}

# Prompt helpers — in --auto mode they take the default with no prompt.
ask(){ local __v=$1 __p=$2 __d=${3:-} __cur=${!1:-} def ans; def=${__cur:-$__d}
  if [[ $AUTO -eq 1 ]]; then printf -v "$__v" '%s' "$def"; return; fi
  if [[ -n $def ]]; then read -rp "  $__p [$def]: " ans || true; else read -rp "  $__p: " ans || true; fi
  printf -v "$__v" '%s' "${ans:-$def}"; }
asksecret(){ local __v=$1 __p=$2 __cur=${!1:-} ans
  if [[ $AUTO -eq 1 || -n $__cur ]]; then printf -v "$__v" '%s' "$__cur"; return; fi
  read -rsp "  $__p: " ans || true; echo; printf -v "$__v" '%s' "$ans"; }
yesno(){ local __v=$1 __p=$2 __d=${3:-y} ans
  # The default can be a raw, unvalidated conf-file value (e.g. AUTO_TRIAGE=yes
  # or STARTER_PACK=true), not just the clean y/n every existing caller passes
  # (literals, or b2yn()'s always-y/n output) — coerce ONCE, up front, so
  # --auto and the interactive Enter-takes-default fallback agree on what
  # counts as "yes" instead of each doing its own ad hoc test.
  #
  # Widened past a bare ^[Yy] so common truthy spellings in a hand-edited
  # setup.conf (true/True/TRUE, 1, on/ON) also read as yes — every alternative
  # except [Yy] is fully anchored (a leading ^ shared by the whole group, and
  # its own trailing $) so it matches the WHOLE default value, not a prefix:
  # "TRUE" isn't missed by a lowercase-only "true" test, and "online"/"1000"
  # can't false-positive off the "on"/"1" arms the way an unanchored substring
  # test would. A default of "" can't reach this test at all — `${3:-y}` above
  # already turned it into "y" (bash's `:-` triggers on unset OR empty).
  [[ $__d =~ ^([Yy]|[Tt][Rr][Uu][Ee]$|1$|[Oo][Nn]$) ]] && __d=y || __d=n
  if [[ $AUTO -eq 1 ]]; then printf -v "$__v" '%s' "$__d"; return; fi
  read -rp "  $__p ($([[ $__d == y ]] && echo 'Y/n' || echo 'y/N')): " ans || true
  ans=${ans:-$__d}; [[ $ans =~ ^[Yy] ]] && printf -v "$__v" '%s' y || printf -v "$__v" '%s' n; }

# The HTTP status of a URL, or 000 when no answer came. curl prints 000 itself
# and exits nonzero on a failed connection, so an echo after || gave 000000.
# Arguments after the URL go to curl.
httpcode(){ local u=$1 c; shift
  c=$(curl -k -s -o /dev/null -w '%{http_code}' -m 8 "$@" "$u" 2>/dev/null) || true
  printf '%s' "${c:-000}"; }

# Fetch a gateway/provider's /v1/models ids, sorted, one per line. Silent on
# any failure (empty output) — callers tell "reachable but empty" from
# "fetch failed" via `${#MODELS[@]}`.
# The gateway base with every trailing slash and then one trailing /v1 dropped.
# Every client adds /v1 itself (fetch_gateway_models below, and each client of
# the app), so a base that ends in /v1 asked for /v1/v1 (cloud review 3, I2). A
# /v1 segment inside the path stays. soc_ai/config.py drops the same suffix.
gateway_base(){
  local u=$1
  while [[ $u == */ ]]; do u=${u%/}; done
  [[ $u == */v1 ]] && u=${u%/v1}
  printf '%s' "$u"
}

# The gateway base that goes to .env. The app drops one trailing /v1 from that
# value. A base that still ends in /v1 after the drop, for a gateway under a root
# path of /v1, therefore keeps the /v1 that the app drops.
env_gateway_base(){
  local u=$1 base
  while [[ $u == */ ]]; do u=${u%/}; done
  base=$(gateway_base "$u")
  [[ $(gateway_base "$base") == "$base" ]] || base=$u
  printf '%s' "$base"
}

# Each address of an ES_HOSTS value, one on a line. The value is a comma list or a
# JSON list. Only the outer brackets of a JSON list go, because an IPv6 address
# has brackets of its own.
es_urls(){ local v u urls=()
  v=$(trim "$1")
  if [[ $v == \[*\] ]]; then v=${v#\[}; v=${v%\]}; v=${v//\"/}; fi
  IFS=',' read -ra urls <<< "$v" || true
  for u in "${urls[@]}"; do
    u=$(trim "$u")
    [[ -z $u ]] || printf '%s\n' "$u"
  done
}

# True for an IPv6 address: 8 groups of 1 to 4 hexadecimal digits, or fewer groups
# and one ::. A dotted IPv4 address can stand for the last two groups.
ipv6_ok(){ local h=$1 left right side part parts n=0
  if [[ $h == *.* ]]; then
    ipv4_host "${h##*:}" && [[ $h == *:* ]] || return 1
    h=${h%:*}:0:0
  fi
  left=$h; right=""
  if [[ $h == *::* ]]; then left=${h%%::*}; right=${h#*::}; fi
  for side in "$left" "$right"; do
    [[ -z $side ]] && continue
    # read drops one empty group at the end, so a colon at the end fails here.
    [[ $side != *: ]] || return 1
    IFS=: read -ra parts <<< "$side"
    for part in "${parts[@]}"; do
      [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
      n=$((n+1))
    done
  done
  if [[ $h == *::* ]]; then (( n <= 7 )); else (( n == 8 )); fi
}

# True for a host that the app can read. $1 is the host with no brackets, and $2
# is y for an IPv6 address in brackets. The check covers the common typing errors:
# a character that no host has, a dotted number that is no IPv4 address, and a
# wrong IPv6 address. It does not decode a name that starts with xn--. The app
# makes the full check.
host_ok(){ local h=$1 part parts bad='[]%<>^|[]'
  if [[ $2 == y ]]; then ipv6_ok "$h"; return; fi
  [[ $h =~ $bad ]] && return 1
  h=${h%.}
  # A host is a dotted number when its last part is a number.
  [[ $h =~ \.[0-9]+$ ]] || return 0
  IFS=. read -ra parts <<< "$h"
  (( ${#parts[@]} <= 4 )) || return 1
  for part in "${parts[@]}"; do
    # A part with a zero in front is octal, for the app and for the shell.
    [[ $part =~ ^(0[0-7]{0,9}|[1-9][0-9]{0,2})$ ]] && (( part <= 255 )) || return 1
  done
}

# Refuse a URL setting that the app refuses: no scheme, white space, no host, a
# host that host_ok refuses, or a port that is no number up to 65535. $1 is the name of the setting. The app
# does not start with such a value. --auto stops here. An interactive run gets a
# warning and status 1, and the caller asks again. A blank value passes. ES_HOSTS
# takes a list. $2 is the text that the operator typed, for a value that setup.sh
# changed. The message then shows that text.
url_ok(){ local name=$1 v=${!1:-} typed=${2:-} u auth host port msg urls v6
  local json_list='^\[[[:space:]]*"[^"\]+"([[:space:]]*,[[:space:]]*"[^"\]+")*[[:space:]]*\]$'
  urls=("$v")
  if [[ $name == ES_HOSTS ]]; then
    v=$(trim "$v")
    if [[ $v == \[* && ! $v =~ $json_list ]]; then
      msg="${name} must be a comma list or a JSON list of quoted URLs. The value is '${v}'."
      [[ $AUTO -eq 1 ]] && die "$msg"
      warn "$msg"
      return 1
    fi
    mapfile -t urls < <(es_urls "$v")
  fi
  for u in "${urls[@]}"; do
    u=$(trim "$u")
    [[ -z $u ]] && continue
    # The authority: no path, no user and no password.
    auth=${u#*://}; auth=${auth%%[/?#]*}; auth=${auth##*@}
    v6=n
    if [[ $auth == \[*\]* ]]; then v6=y; host=${auth%%]*}; host=${host#\[}; port=${auth#*]}
    else host=${auth%%:*}; port=${auth#"$host"}; fi
    # The base of http://v1 is http:/, because the cut takes the host.
    if [[ -n $typed && ${u,,} =~ ^https?:/?$ ]]; then msg="${name} must name a host before /v1."
    elif [[ ! ${u,,} =~ ^https?:// ]]; then msg="${name} must start with http:// or https://."
    elif [[ $u == *[[:space:]]* ]]; then msg="${name} must hold no white space."
    elif [[ -z $host ]]; then msg="${name} must name a host."
    elif ! host_ok "$host" "$v6"; then msg="The host of ${name} must be a valid name or address."
    elif [[ ! $port =~ ^(:0*[0-9]{0,5})?$ ]] || (( 10#0${port#:} > 65535 )); then
      msg="The port of ${name} must be a number up to 65535."
    else continue; fi
    msg+=" The value is '${typed:-$u}'."
    [[ $AUTO -eq 1 ]] && die "$msg"
    warn "$msg"
    return 1
  done
}

# The default Elasticsearch URL of a grid URL: port 9200 on the same host.
es_default(){ local u=${1%/} auth
  auth=${u#*://}; auth=${auth%%[/?#]*}
  [[ $auth =~ ^(.*):[0-9]*$ ]] && auth=${BASH_REMATCH[1]}
  printf '%s://%s:9200' "${u%%://*}" "$auth"
}

# The host part of a gateway URL, in lower case, with no port, no brackets and
# no trailing dot. The host ends at the first /, ? or #.
gateway_host(){
  local u=${1#*://}
  u=${u%%[/?#]*}; u=${u##*@}
  if [[ $u == \[* ]]; then u=${u#\[}; u=${u%%]*}; else u=${u%%:*}; fi
  u=${u%.}
  printf '%s' "${u,,}"
}

# True for a full dotted IPv4 address. A name such as 10.example.com is not one,
# so the address ranges below never match it.
ipv4_host(){
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ $1 =~ ^${octet}\.${octet}\.${octet}\.${octet}$ ]]
}

# The subjectAltName entry of one certificate name: IP:<address> or DNS:<name>.
# Status 1 for any other text. openssl takes a URL or a space as a DNS name, and a
# comma adds an entry, so the check is here.
cert_name(){
  local label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
  if ipv4_host "$1" || { [[ $1 == *:*:* ]] && ipv6_ok "$1"; }; then printf 'IP:%s' "$1"
  # Digits and dots are an address with an error. They are no name.
  elif [[ ! $1 =~ ^[0-9.]+$ && ${#1} -le 253 && $1 =~ ^${label}(\.${label})*$ ]]; then printf 'DNS:%s' "$1"
  else return 1; fi
}

# Refuse a CERT_HOST that is no certificate name. --auto stops here. An
# interactive install gets a warning and status 1, and the caller asks again.
cert_host_ok(){
  cert_name "$CERT_HOST" >/dev/null && return 0
  [[ $AUTO -eq 1 ]] \
    && die "CERT_HOST must be an IP address or a DNS name with no scheme and no port. The value is '${CERT_HOST}'."
  warn "Type an IP address or a DNS name with no scheme and no port. The value is '${CERT_HOST}'."
  return 1
}

# Refuse an HTTPS domain or a certificate source that scripts/tls-proxy.sh
# refuses. The domain rule is valid_domain of that script. Both work as
# cert_host_ok does. A blank domain passes, because it is the direct path.
https_domain_ok(){ local msg
  [[ -z $1 || $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] && return 0
  msg="The HTTPS domain may hold letters, digits, dots and hyphens, with at least one dot. The value is '$1'."
  [[ $AUTO -eq 1 ]] && die "$msg"
  warn "$msg"
  return 1
}
https_ca_ok(){
  [[ $1 == auto || $1 == internal ]] && return 0
  [[ $AUTO -eq 1 ]] && die "HTTPS_CA must be auto or internal. The value is '$1'."
  warn "The certificate source must be auto or internal. The value is '$1'."
  return 1
}

# True when both files of the certificate exist. setup.sh then makes no new pair
# and reads no CERT_HOST.
have_certs(){ [[ -f certs/cert.pem && -f certs/key.pem ]]; }

# True for a loopback name or address. In the soc-ai container, such a host is
# the container itself (cloud review 3, I16c).
loopback_host(){
  case $1 in localhost|*.localhost|::1) return 0 ;; esac
  ipv4_host "$1" && [[ $1 == 127.* ]]
}

# True for a host that is in the network: a loopback, private or link-local
# address, a name with one label, or a name on a special-use or local suffix.
# The local route turns on no redaction, so a gateway at any other host gets
# each prompt in clear (cloud review 3, I16a).
internal_host(){
  local h=$1
  loopback_host "$h" && return 0
  if [[ $h == *:* ]]; then
    case $h in f[cd][0-9a-f][0-9a-f]:*|fe80:*) return 0 ;; esac
    return 1
  fi
  if ipv4_host "$h"; then
    case $h in 10.*|192.168.*|169.254.*) return 0 ;; esac
    [[ $h =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
    [[ $h =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\. ]] && return 0
    return 1
  fi
  case $h in *.local|*.lan|*.internal|*.home.arpa) return 0 ;; esac
  # A number is an IPv4 address in another form. It is no name with one label.
  [[ $h =~ ^([0-9]+|0x[0-9a-f]*)$ ]] && return 1
  [[ -n $h && $h != *.* ]] && return 0
  return 1
}

fetch_gateway_models(){
  local base key=$2 insecure=$3 vflag=""
  base=$(gateway_base "$1")
  local hdr=()
  [[ $insecure == n ]] && vflag="-k"
  [[ -n $key ]] && hdr=(-H "Authorization: Bearer ${key}")
  curl -fsS $vflag -m 12 "${hdr[@]}" "${base}/v1/models" 2>/dev/null \
    | grep -oE '"id"[[:space:]]*:[[:space:]]*"[^"]+"' | sed -E 's/.*"([^"]+)"$/\1/' | sort
}

# Resolve the release version to pin the prebuilt GHCR image to, so --prebuilt
# never rides the mutable `:latest` tag (an unaudited moving target — every pull
# would be a silent upgrade). Prefer the repo VERSION in pyproject.toml; fall
# back to the newest `v*` git tag. Prints nothing if neither is resolvable.
resolve_release_version(){
  local v=""
  if [[ -r pyproject.toml ]]; then
    v=$(grep -m1 -E '^version[[:space:]]*=' pyproject.toml | sed -E 's/.*"([^"]+)".*/\1/')
  fi
  if [[ -z $v ]] && command -v git >/dev/null 2>&1 && git rev-parse --git-dir >/dev/null 2>&1; then
    v=$(git tag --list 'v*' --sort=-v:refname 2>/dev/null | head -1 | sed 's/^v//')
  fi
  printf '%s' "$v"
}

# Detect the events index pattern that actually matches THIS grid, so it's right
# on a single-node grid (local `logs-*` data streams) AND a multi-node one
# (reached cross-cluster as `*:logs-*`). Counts Suricata alerts under each
# prefix and picks the one with hits — querying both and unioning would
# double-count on a grid that registers a self-remote cluster. Prints nothing
# when no search gave a count, because the grid type is then unknown. $1 is one
# Elasticsearch address.
detect_events_pattern(){
  local es=$1 pfx cnt answered=n
  for pfx in '' '*:'; do
    cnt=$(curl -k -s -m 8 -u "${SO_USERNAME}:${SO_PASSWORD}" \
      "${es%/}/${pfx}logs-*/_search?ignore_unavailable=true&allow_no_indices=true" \
      -H 'Content-Type: application/json' \
      -d '{"size":0,"track_total_hits":1,"query":{"term":{"event.dataset":"suricata.alert"}}}' 2>/dev/null \
      | grep -oE '"value"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | grep -oE '[0-9]+$')
    [[ -n ${cnt:-} ]] && answered=y
    [[ -n ${cnt:-} && $cnt -gt 0 ]] && { printf '%slogs-*' "$pfx"; return 0; }
  done
  # No alert under either prefix: the single-node form.
  [[ $answered == n ]] || printf 'logs-*'
}

echo
printf '%s\n' "${B}soc-ai setup${N} — guided Docker install"
# Resolve the config file: explicit --config, else setup.conf if it exists.
[[ -z $CONF && -r $DEFAULT_CONF ]] && CONF="$DEFAULT_CONF"
if [[ -n $CONF ]]; then
  [[ -r $CONF ]] || die "config file not found: $CONF"
  load_conf "$CONF" && ok "Loaded settings from ${B}${CONF}${N}"
fi
[[ $AUTO -eq 1 ]] && info "Automated mode (no prompts)." || info "Interactive mode — press Enter to accept [defaults]."
# --auto with nothing to go on would silently fall through to placeholder
# defaults and fail later — stop with a clear instruction instead.
if [[ $AUTO -eq 1 && -z $CONF && ! -f .env && -z ${SO_HOST:-} ]]; then
  die "--auto needs settings but found none. Run:  cp setup.conf.example setup.conf  → edit it → ./setup.sh --auto"
fi
# --auto reads the values of the steps after .env here, so a bad value stops the
# install before it writes a file. --env-only does not reach those steps.
if [[ $AUTO -eq 1 && $ENVONLY -eq 0 ]]; then
  [[ -z ${CERT_HOST:-} ]] || have_certs || cert_host_ok
  _domain=${HTTPS_DOMAIN:-$(env_readback SOC_AI_DOMAIN)}
  https_domain_ok "$_domain"
  [[ -z $_domain || -z ${HTTPS_CA:-} ]] || https_ca_ok "$HTTPS_CA"
fi
hr

# ── 1. prerequisites ──────────────────────────────────────────────────────────
info "Checking prerequisites…"
for t in curl openssl; do command -v "$t" >/dev/null 2>&1 || die "'$t' is required but not installed (try: sudo dnf install -y $t  /  sudo apt install -y $t)"; done

if [[ $ENVONLY -eq 0 ]]; then
need_docker=0
command -v docker >/dev/null 2>&1 || need_docker=1
if [[ $need_docker -eq 0 ]] && ! docker compose version >/dev/null 2>&1; then
  warn "docker is present but the 'compose' plugin is missing"; need_docker=1; fi
if [[ $need_docker -eq 1 ]]; then
  warn "Docker (with the compose plugin) is not installed."
  yesno DOIT "Install Docker now, using Docker's official installer? (needs sudo)" y
  [[ $DOIT == y ]] || die "Install Docker + the compose plugin, then re-run ./setup.sh"
  # Docker's get.docker.com detects the distro (Debian / Ubuntu / Fedora /
  # RHEL / Rocky / Alma / CentOS …) and installs docker-ce + the compose and
  # buildx plugins from the right repo. One path instead of per-distro logic.
  info "Installing Docker (Docker's installer detects your distro)…"
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh \
    || die "couldn't download get.docker.com — check the network, or install Docker yourself"
  if ! sudo sh /tmp/get-docker.sh 2>/tmp/get-docker.err; then
    # get.docker.com has no packages for some fresh EL10 distros — it points the
    # repo at e.g. download.docker.com/linux/rocky/$releasever (rocky/10), which
    # doesn't exist yet. Docker's centos/<ver> packages are EL-compatible; write a
    # CLEAN repo for them and retry. (Note: the gpgkey is .../linux/centos/gpg —
    # a fixed key path, NOT a version dir — so we can't just sed the broken repo.)
    ver=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID%%.*}")
    if [[ -n ${ver:-} ]] && command -v dnf >/dev/null 2>&1; then
      warn "get.docker.com has no packages for this EL${ver} distro; retrying with Docker's centos/${ver} packages…"
      sudo tee /etc/yum.repos.d/docker-ce.repo >/dev/null <<EOF
[docker-ce-stable]
name=Docker CE Stable - centos ${ver}
baseurl=https://download.docker.com/linux/centos/${ver}/\$basearch/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/centos/gpg
EOF
      sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin \
        || die "Docker install failed even via the centos/${ver} repo (see /tmp/get-docker.err) — install Docker yourself, then re-run"
    else
      die "Docker install failed (see /tmp/get-docker.err) — install Docker yourself, then re-run"
    fi
  fi
  rm -f /tmp/get-docker.sh /tmp/get-docker.err
  sudo systemctl enable --now docker 2>/dev/null || true
  # Let this user run docker without sudo from next login on.
  sudo usermod -aG docker "$USER" 2>/dev/null || true
  docker compose version >/dev/null 2>&1 || sudo docker compose version >/dev/null 2>&1 \
    || die "Docker installed but 'docker compose' isn't working — check the install output above"
fi
if docker info >/dev/null 2>&1; then DC="docker compose"
else DC="sudo docker compose"; warn "Using sudo for docker this run — log out/in (or run 'newgrp docker') to use docker without sudo."; fi
ok "Docker ready — $(docker --version 2>/dev/null | cut -d, -f1)"
fi

# ── 2. configuration (.env) ───────────────────────────────────────────────────
hr
RECFG=y
# A fresh install has no .env yet. Only a fresh install may put a new store in
# PostgreSQL: on a re-run the SQLite store can hold data, and a switch would
# leave it behind while the console shows an empty store.
FRESH_ENV=1; [[ -f .env ]] && FRESH_ENV=0
if [[ -f .env ]]; then yesno RECFG ".env already exists — reconfigure it?" n
  if [[ $RECFG == n ]]; then
    info "Keeping the existing .env."
    # --auto answers no here, so a changed setup file has no effect on .env.
    if [[ -n $CONF ]]; then
      _again="./setup.sh"; [[ $CONF == "$DEFAULT_CONF" ]] || _again+=" --config ${CONF}"
      info "setup.sh applies no connection setting of ${CONF}. To apply them, run ${_again} with no --auto and answer y."
    fi
  fi
fi

if [[ $RECFG == y ]]; then
  # Read before the first question, so a bad value stops the install here.
  _so_tls=$(b2yn SO_VERIFY_SSL "${SO_VERIFY_SSL:-false}")
  _llm_tls=$(b2yn LITELLM_VERIFY_SSL "${LITELLM_VERIFY_SSL:-true}")
  _api_auth=$(b2yn API_AUTH_REQUIRED "${API_AUTH_REQUIRED:-true}")
  # The redaction setting of setup.conf or the environment, else the one of the
  # existing .env.
  _redact=$(b2yn ANALYST_CLOUD_REDACTION "${ANALYST_CLOUD_REDACTION:-$(env_readback ANALYST_CLOUD_REDACTION)}")
  # A reconfigure keeps these two values of .env, so envsafe would stop on them
  # after the last question.
  for _kept in CONFIG_SECRET_KEY BOOTSTRAP_ADMIN_PASSWORD; do
    [[ -z ${!_kept:-} && $(env_readback "$_kept") == *[\'\\]* ]] || continue
    die "${_kept} in .env contains a single quote or a backslash. setup.sh cannot keep that value. Set another value for ${_kept} in .env or in setup.conf."
  done
  info "Security Onion connection:"
  # A refused value is no default of the next question.
  while :; do
    ask SO_HOST "  Security Onion URL" "${SO_HOST:-https://your-so-grid}"
    url_ok SO_HOST && break
    SO_HOST=""
  done
  yesno SO_TLS "  Verify the grid's TLS cert? (No for a self-signed SO)" "$_so_tls"
  ask SO_USERNAME "  SO analyst username" "${SO_USERNAME:-}"
  asksecret SO_PASSWORD "  SO analyst password"
  while :; do
    ask ES_HOSTS "  Elasticsearch URL" "${ES_HOSTS:-$(es_default "$SO_HOST")}"
    url_ok ES_HOSTS && break
    ES_HOSTS=""
  done
  [[ -n ${SO_HOST:-} && -n ${SO_USERNAME:-} && -n ${SO_PASSWORD:-} ]] \
    || die "SO_HOST, SO_USERNAME and SO_PASSWORD are required."
  envsafe SO_HOST SO_USERNAME SO_PASSWORD ES_HOSTS

  # Validate SO + ES BEFORE the long build, so a typo'd host/password fails in
  # seconds instead of after a 3-minute build and a first hunt.
  info "Checking the grid…"
  code=$(httpcode "$SO_HOST")
  [[ $code == 000 ]] && warn "Can't reach SO at $SO_HOST (no response) — check the URL/network." \
                     || ok "Security Onion reachable (HTTP $code)."
  # curl takes one URL, so the check and the pattern detection read the first
  # address of a list, as the doctor does.
  _es_first=""; read -r _es_first < <(es_urls "$ES_HOSTS") || true
  ecode=$(httpcode "$_es_first" -u "${SO_USERNAME}:${SO_PASSWORD}")
  case "$ecode" in
    200|201) ok "Elasticsearch credentials OK." ;;
    401|403) warn "Elasticsearch rejected those credentials (HTTP $ecode) — double-check the username/password." ;;
    000)     warn "Can't reach Elasticsearch at $_es_first — check the URL/network." ;;
    *)       ok  "Elasticsearch reachable (HTTP $ecode)." ;;
  esac

  echo
  # This release offers no cloud route. Three reviews in a row found internal
  # names and credentials that the redaction leaves in clear, so the installer
  # asks for the address of a gateway that the operator runs. The redaction code and its
  # settings stay. docs/SAFETY_MODEL.md, section "Egress redaction for a cloud
  # model", states the settings of a cloud provider by hand.
  case ${LLM_ROUTE:-1} in
    1) ;;
    2) die "LLM_ROUTE=2 asks for the cloud route. This release of setup.sh offers no cloud route. For a provider outside the network, set ANALYST_CLOUD_REDACTION=true in setup.conf. Then set LLM_ROUTE=1. docs/SAFETY_MODEL.md, section 'Cloud route of the installer', states why and lists what the redaction leaves in clear." ;;
    *) die "LLM_ROUTE must be 1, the local route. The value is '${LLM_ROUTE}'." ;;
  esac
  LLM_ROUTE=1
  info "AI model: soc-ai reaches it through a gateway that you run, such as LiteLLM, vLLM or Ollama."
  info "For an install with no backend, see docs/LESSER_MODELS.md, section Standing one up."
  # No default address. In the container, localhost is the container itself,
  # so the old default http://localhost:4000 reached no gateway (I16c).
  # The app refuses a URL with no scheme and does not start, so setup.sh takes
  # none. The refused value is no default of the next question: Enter then
  # leaves the URL blank, which gets the warning below.
  while :; do
    ask LITELLM_BASE_URL "  Gateway URL, for example http://your-litellm-gateway:4000" "${LITELLM_BASE_URL:-}"
    # The first check reads the value that the operator typed, so its message
    # shows that value. The second one reads the base that the app uses: the
    # base of http://v1 has no host.
    if url_ok LITELLM_BASE_URL; then
      _given_base=$(trim "$LITELLM_BASE_URL"); _typed_base=$_given_base
      while [[ $_given_base == */ ]]; do _given_base=${_given_base%/}; done
      LITELLM_BASE_URL=$(gateway_base "$_given_base")
      if url_ok LITELLM_BASE_URL "$_typed_base"; then
        LITELLM_BASE_URL=$(env_gateway_base "$_given_base")
        break
      fi
    fi
    LITELLM_BASE_URL=""
  done
  asksecret LITELLM_API_KEY "  Gateway API key (blank if none)"
  # An http:// gateway has no certificate, so the setting keeps its value.
  LLM_TLS=$_llm_tls
  [[ ${LITELLM_BASE_URL,,} != https://* ]] \
    || yesno LLM_TLS "  Verify the gateway's TLS cert? (No for a self-signed gateway)" "$_llm_tls"
  if [[ $_given_base != "$LITELLM_BASE_URL" ]]; then
    info "The base URL ends in /v1. soc-ai adds /v1 to each call, so setup.sh writes ${LITELLM_BASE_URL}."
  fi
  envsafe LITELLM_BASE_URL LITELLM_API_KEY
  # A blank or loopback gateway gets a warning only. A gateway outside the
  # network with the redaction off stops --auto and asks for a typed yes in an
  # interactive run (final review F3).
  _gw_host=$(gateway_host "$LITELLM_BASE_URL")
  if [[ -z $LITELLM_BASE_URL ]]; then
    warn "No gateway URL. soc-ai cannot reach a model until LITELLM_BASE_URL holds a URL."
  elif loopback_host "$_gw_host"; then
    warn "The gateway URL names ${_gw_host}. In the soc-ai container, ${_gw_host} is the container itself."
    warn "soc-ai then reaches no gateway, also when the gateway runs on this host."
    warn "Use an address that the container can reach. See docs/DOCKER.md, section 'A gateway on the soc-ai host'."
  elif ! internal_host "$_gw_host" && [[ $_redact == y ]]; then
    warn "The gateway ${_gw_host} is not an internal address. The redaction is on."
    warn "Some data still leaves the network in clear with the redaction on."
    warn "docs/SAFETY_MODEL.md, section 'Cloud route of the installer', lists that data."
  elif ! internal_host "$_gw_host"; then
    warn "The gateway ${_gw_host} is not an internal address. setup.sh turns on no redaction."
    warn "Each prompt then goes to that host with the alert data in clear."
    _clear_stop="Use a gateway in the network, or set ANALYST_CLOUD_REDACTION=true in setup.conf. docs/SAFETY_MODEL.md, section 'Cloud route of the installer', lists what the redaction leaves in clear."
    # setup.sh reads the name and resolves nothing. A gateway in the network can
    # have a name on a public domain, so the message names the ways to pass.
    if ! ipv4_host "$_gw_host" && [[ $_gw_host != *:* ]]; then
      _clear_stop="setup.sh reads the gateway name and does not resolve it. For a gateway in the network, use its private IP address. A name that ends in .lan, .local, .internal or .home.arpa also passes. ${_clear_stop}"
    fi
    if [[ $AUTO -eq 1 ]]; then
      die "ANALYST_CLOUD_REDACTION is off, so setup.sh stops before it writes .env. ${_clear_stop}"
    fi
    read -rp "  Type yes to send the alert data to ${_gw_host} in clear: " _clear_ok || true
    [[ ${_clear_ok:-} == yes ]] \
      || die "You did not type yes. setup.sh stops before it writes .env. ${_clear_stop}"
  fi

  # HEAVY_MODEL is the old name for ANALYST_MODEL — honor it if a config file
  # still uses it, so upgrades don't silently lose the setting.
  ANALYST_MODEL="${ANALYST_MODEL:-${HEAVY_MODEL:-}}"

  # Fetch the gateway's model list so ANALYST_MODEL can't be silently wrong (a
  # wrong value answers /v1/models fine but 400s every hunt). No python needed.
  mapfile -t MODELS < <(fetch_gateway_models "$LITELLM_BASE_URL" "${LITELLM_API_KEY:-}" "$LLM_TLS")
  if [[ ${#MODELS[@]} -gt 0 ]]; then
    ok "Gateway serves ${#MODELS[@]} models."
    # default: existing value, else a sensible reasoning model if present
    hv="${ANALYST_MODEL:-}"
    if [[ -z $hv ]]; then for m in "${MODELS[@]}"; do [[ $m == *deepseek* || $m == *70b* || $m == *qwen*reason* ]] && { hv=$m; break; }; done; fi
    if [[ $AUTO -eq 1 ]]; then
      ANALYST_MODEL="${ANALYST_MODEL:-$hv}"
    else
      echo "    Pick the analyst model (used for every hunt):"
      i=1; for m in "${MODELS[@]}"; do printf '      %2d) %s%s\n' "$i" "$m" "$([[ $m == "$hv" ]] && echo '   ← suggested')"; i=$((i+1)); done
      read -rp "  Number or model name [${hv:-1}]: " sel || true
      sel=${sel:-${hv:-1}}
      if [[ $sel =~ ^[0-9]+$ ]] && (( sel>=1 && sel<=${#MODELS[@]} )); then ANALYST_MODEL="${MODELS[$((sel-1))]}"
      else ANALYST_MODEL="$sel"; fi
    fi
    printf '%s\n' " ${MODELS[*]} " | grep -q " ${ANALYST_MODEL} " \
      && ok "Analyst model: ${B}${ANALYST_MODEL}${N}" \
      || warn "ANALYST_MODEL '${ANALYST_MODEL}' is not in the gateway list. Hunts fail until it is."
  else
    warn "setup.sh could not list the gateway models. The gateway is unreachable, the key is wrong, or the TLS setting does not match."
    ask ANALYST_MODEL "  Analyst model your gateway serves" "${ANALYST_MODEL:-soc-ai-analyst}"
  fi

  echo
  info "Grid-specific tuning:"
  # Unions SO's own tag with the ECS field Elastic Defend endpoint alerts carry
  # instead. Neither label alone covers a grid. See .env.example.
  ask WEBUI_ALERTS_QUERY "  Alerts OQL filter" \
    "${WEBUI_ALERTS_QUERY:-tags:alert OR event.kind:alert}"
  # Auto-detect the events index pattern unless the operator pinned one. `logs-*`
  # for a single-node grid; `*:logs-*` when the data is only reachable
  # cross-cluster (multi-node). Either way the alerts console + agent searches
  # find the data — the old `*:so-*` default matched the wrong index family and
  # left the console empty.
  if [[ -z ${EVENTS_INDEX_PATTERN:-} && -n ${SO_USERNAME:-} && -n ${SO_PASSWORD:-} && -n ${ES_HOSTS:-} ]]; then
    info "  Detecting the events index pattern from the grid…"
    EVENTS_INDEX_PATTERN=$(detect_events_pattern "$_es_first")
    if [[ -z $EVENTS_INDEX_PATTERN ]]; then
      warn "  The grid gave no alert count, so setup.sh did not detect the pattern. The default is logs-*."
    elif [[ ${EVENTS_INDEX_PATTERN} == \*:* ]]; then
      ok "  Multi-node / cross-cluster grid → ${B}${EVENTS_INDEX_PATTERN}${N}"
    else
      ok "  Single-node grid → ${B}${EVENTS_INDEX_PATTERN}${N}"
    fi
  fi
  ask EVENTS_INDEX_PATTERN "  Events index pattern (single-node: logs-*  ·  multi-node: *:logs-*)" "${EVENTS_INDEX_PATTERN:-logs-*}"
  # Carry the same cross-cluster prefix to the cases/detections/playbooks indices.
  EIDX_PFX=""; [[ ${EVENTS_INDEX_PATTERN} == \*:* ]] && EIDX_PFX="*:"
  yesno APIAUTH "  Require login/token for the API? (recommended)" "$_api_auth"
  if [[ $APIAUTH == n ]]; then
    warn "API auth OFF — admin endpoints answer ANY caller that can reach the port."
    warn "  Not just writes (secret edits, user/token creation) but admin READS:"
    warn "  the user table, config, and which connection secrets are set. Safe only"
    warn "  on a loopback-bound dev box — choose 'yes' for any host reachable on the LAN."
  fi

  echo
  info "Enrichment feeds (optional):"
  # abuse.ch (URLhaus / ThreatFox / Feodo) now requires a free Auth-Key. Without
  # it those three feeds are skipped on every `blocklists refresh` (Tor + cloud
  # prefixes still work). Blank = skip. Register at https://auth.abuse.ch/ .
  ask ABUSE_CH_AUTH_KEY "  abuse.ch Auth-Key (blank to skip URLhaus/ThreatFox/Feodo)" "${ABUSE_CH_AUTH_KEY:-}"
  # MaxMind GeoLite2 (GeoIP/ASN enrichment). Free key: https://www.maxmind.com/en/geolite2/signup
  # Documented in docs/DOCKER.md but previously missing here — GeoIP silently
  # no-ops without it.
  ask MAXMIND_LICENSE_KEY "  MaxMind GeoLite2 license key, optional. Copy the .mmdb files by hand, see docs/BLOCKLISTS.md" "${MAXMIND_LICENSE_KEY:-}"

  echo
  info "Day-1 automation:"
  # Plain yesno, no `case`/die validation like LLM_ROUTE's — deliberate. yesno's
  # --auto branch coerces its default through the same ^[Yy] test the interactive
  # branch uses (see yesno() above), so a junk conf value (e.g. AUTO_TRIAGE=maybe)
  # degrades to "n", never an unsafe state; a hard validation gate would be
  # redundant here.
  yesno AUTO_TRIAGE "  Auto-triage the alert backlog on a schedule? (every 5 min, ≤25 targets/sweep, high-severity+)" "${AUTO_TRIAGE:-y}"
  yesno STARTER_PACK "  Install the 10-runbook starter pack after start? (grounds verdicts; idempotent)" "${STARTER_PACK:-y}"

  echo
  info "Store:"
  # SQLite is the default and suits one site. PostgreSQL takes the writes of a
  # large estate; the compose "postgres" profile runs it next to soc-ai. A store
  # already in PostgreSQL stays there. See docs/DOCKER.md, PostgreSQL.
  PG_URL=$(env_readback SOC_AI_DATABASE_URL); PG_COMPOSE=n
  # Read back before the managed block is rewritten: the server keeps the
  # password it started with, so a new one would lock soc-ai out.
  SOC_AI_POSTGRES_PASSWORD=${SOC_AI_POSTGRES_PASSWORD:-$(env_readback SOC_AI_POSTGRES_PASSWORD)}
  if [[ -n $PG_URL ]]; then
    STORE_POSTGRES=y
    info "  The store is in PostgreSQL (SOC_AI_DATABASE_URL). It stays there."
    [[ $PG_URL == *@postgres:5432/* ]] && PG_COMPOSE=y
  else
    yesno STORE_POSTGRES "  Keep the store in PostgreSQL? Yes suits a large network, no keeps SQLite" "${STORE_POSTGRES:-n}"
    if [[ $STORE_POSTGRES == y && $FRESH_ENV -eq 0 ]]; then
      warn "This host already has a .env, so its SQLite store can hold data. The store stays in SQLite."
      warn "  To move it, follow docs/DOCKER.md, PostgreSQL: soc-ai store migrate copies every table."
      STORE_POSTGRES=n
    fi
    if [[ $STORE_POSTGRES == y ]]; then
      SOC_AI_POSTGRES_PASSWORD=${SOC_AI_POSTGRES_PASSWORD:-$(genpw)}
      [[ $SOC_AI_POSTGRES_PASSWORD =~ ^[A-Za-z0-9._~-]+$ ]] \
        || die "SOC_AI_POSTGRES_PASSWORD may hold letters, digits, '.', '_', '~' and '-' only. The store URL carries it."
      PG_URL="postgresql+asyncpg://soc_ai:${SOC_AI_POSTGRES_PASSWORD}@postgres:5432/soc_ai"
      PG_COMPOSE=y
    fi
  fi

  # A reconfigure keeps the key and the password of the existing .env. A new key
  # cannot decrypt the secrets that the console saved, and soc-ai reads the
  # password only when it creates the first admin.
  _env_key=$(env_readback CONFIG_SECRET_KEY)
  _env_pw=$(env_readback BOOTSTRAP_ADMIN_PASSWORD)
  CONFIG_SECRET_KEY=${CONFIG_SECRET_KEY:-${_env_key:-$(genfernet)}}
  BOOTSTRAP_ADMIN_PASSWORD=${BOOTSTRAP_ADMIN_PASSWORD:-${_env_pw:-$(genpw)}}
  if [[ -n $_env_key && $CONFIG_SECRET_KEY != "$_env_key" ]]; then
    warn "The given CONFIG_SECRET_KEY replaces the key of .env. soc-ai cannot decrypt the secrets saved with the old key."
  fi
  _pw_kept=n; [[ -n $_env_pw && $BOOTSTRAP_ADMIN_PASSWORD == "$_env_pw" ]] && _pw_kept=y
  # Pin the prebuilt image to the release version, so --prebuilt never rides the
  # mutable :latest tag. Resolved from pyproject.toml (fallback: newest v* tag).
  SOC_AI_IMAGE_TAG=${SOC_AI_IMAGE_TAG:-$(resolve_release_version)}
  envsafe ANALYST_MODEL WEBUI_ALERTS_QUERY ABUSE_CH_AUTH_KEY MAXMIND_LICENSE_KEY \
          CONFIG_SECRET_KEY BOOTSTRAP_ADMIN_PASSWORD PG_URL SOC_AI_POSTGRES_PASSWORD

  [[ -f .env ]] || cp .env.example .env
  sed -i '/# >>> soc-ai setup.sh >>>/,/# <<< soc-ai setup.sh <<</d' .env 2>/dev/null || true
  # A line outside the managed block can still set the redaction. An off value
  # then needs a line of its own in the block.
  _redact_line=""
  if [[ $_redact == y ]]; then _redact_line="ANALYST_CLOUD_REDACTION=true"
  elif [[ -n $(env_readback ANALYST_CLOUD_REDACTION) ]]; then _redact_line="ANALYST_CLOUD_REDACTION=false"; fi
  {
    echo "# >>> soc-ai setup.sh >>>   (this block wins — dotenv last value applies)"
    # Free-text values are single-quoted: literal for compose and dotenv alike
    # (see envsafe above), so `$` and ` #` in a secret survive the parse.
    echo "SO_HOST='${SO_HOST%/}'"
    echo "SO_VERIFY_SSL=$([[ $SO_TLS == y ]] && echo true || echo false)"
    echo "SO_USERNAME='${SO_USERNAME}'"
    echo "SO_PASSWORD='${SO_PASSWORD}'"
    echo "ES_HOSTS='${ES_HOSTS}'"
    echo "ES_USERNAME='${SO_USERNAME}'"
    echo "ES_PASSWORD='${SO_PASSWORD}'"
    echo "ES_VERIFY_SSL=$([[ $SO_TLS == y ]] && echo true || echo false)"
    echo "LITELLM_BASE_URL='${LITELLM_BASE_URL%/}'"
    echo "LITELLM_API_KEY='${LITELLM_API_KEY}'"
    echo "LITELLM_VERIFY_SSL=$([[ $LLM_TLS == y ]] && echo true || echo false)"
    echo "ANALYST_MODEL='${ANALYST_MODEL}'"
    # The installer offers no cloud route, so it turns on no redaction. A true
    # value in setup.conf, in the environment or in the old .env lands in .env.
    [[ -n $_redact_line ]] && echo "$_redact_line"
    [[ -n ${MAXMIND_LICENSE_KEY:-} ]] && echo "MAXMIND_LICENSE_KEY='${MAXMIND_LICENSE_KEY}'"
    [[ ${AUTO_TRIAGE:-n} == y ]] && echo "AUTO_TRIAGE_SCHEDULE_ENABLED=true"
    [[ -n ${ABUSE_CH_AUTH_KEY:-} ]] && echo "ABUSE_CH_AUTH_KEY='${ABUSE_CH_AUTH_KEY}'"
    # Prebuilt installs pin the image to a specific release rather than :latest
    # (an unaudited moving target). Source builds don't pull, so no pin is written.
    if [[ $PREBUILT -eq 1 ]]; then
      if [[ -n ${SOC_AI_IMAGE_TAG:-} ]]; then
        echo "SOC_AI_IMAGE_TAG=${SOC_AI_IMAGE_TAG}"
      else
        echo "# SOC_AI_IMAGE_TAG=   # PIN THIS to a release (e.g. 1.1.0); :latest is an unaudited moving target"
      fi
    fi
    echo "WEBUI_ALERTS_QUERY='${WEBUI_ALERTS_QUERY}'"
    echo "EVENTS_INDEX_PATTERN=${EVENTS_INDEX_PATTERN}"
    echo "CASES_INDEX_PATTERN=${EIDX_PFX}so-case*"
    echo "DETECTIONS_INDEX_PATTERN=${EIDX_PFX}so-detection*"
    echo "PLAYBOOKS_INDEX_PATTERN=${EIDX_PFX}so-playbook*"
    echo "API_AUTH_REQUIRED=$([[ $APIAUTH == y ]] && echo true || echo false)"
    echo "CONFIG_SECRET_KEY='${CONFIG_SECRET_KEY}'"
    echo "BOOTSTRAP_ADMIN_PASSWORD='${BOOTSTRAP_ADMIN_PASSWORD}'"
    echo "SOC_AI_HOST=0.0.0.0"
    echo "SOC_AI_PORT=8443"
    echo "SOC_AI_TLS_CERT=/etc/soc-ai/cert.pem"
    echo "SOC_AI_TLS_KEY=/etc/soc-ai/key.pem"
    echo "SOC_AI_DATA_DIR=/var/lib/soc-ai/data"
    if [[ $STORE_POSTGRES == y ]]; then
      echo "SOC_AI_DATABASE_URL='${PG_URL}'"
      [[ $PG_COMPOSE == y ]] && echo "SOC_AI_POSTGRES_PASSWORD='${SOC_AI_POSTGRES_PASSWORD}'"
    fi
    echo "# <<< soc-ai setup.sh <<<"
  } >> .env
  # In a new .env, each key of the block replaces its line of the template, so
  # one line gives the value. An existing .env can hold a line that was set by
  # hand, so its lines stay.
  if [[ $FRESH_ENV -eq 1 ]]; then
    while read -r _key; do
      sed -i "1,/^# >>> soc-ai setup.sh >>>/s|^${_key}=.*|# ${_key}: see the setup.sh block at the end of this file.|" .env
    done < <(sed -n '/^# >>> soc-ai setup.sh >>>/,$ s/^\([A-Z][A-Z0-9_]*\)=.*/\1/p' .env)
  fi
  # The compose profile goes outside the managed block: scripts/tls-proxy.sh
  # adds and removes "proxy" in the same COMPOSE_PROFILES list.
  [[ $PG_COMPOSE == y ]] && add_compose_profile postgres
  chmod 600 .env
  ok "Wrote .env"

  # Offer to save a reusable config (for automating the next host).
  if [[ $AUTO -eq 0 && -z $CONF ]]; then
    yesno SAVE "Save these answers to ${DEFAULT_CONF} for reuse (./setup.sh --auto)?" n
    if [[ $SAVE == y ]]; then
      umask 077
      {
        echo "# soc-ai automated-install settings — consumed by ./setup.sh --auto"
        echo "# Contains secrets; keep private (chmod 600, gitignored)."
        for k in SO_HOST SO_VERIFY_SSL SO_USERNAME SO_PASSWORD ES_HOSTS ES_VERIFY_SSL \
                 LLM_ROUTE LITELLM_BASE_URL LITELLM_API_KEY LITELLM_VERIFY_SSL ANALYST_MODEL \
                 ANALYST_CLOUD_REDACTION \
                 WEBUI_ALERTS_QUERY EVENTS_INDEX_PATTERN API_AUTH_REQUIRED \
                 MAXMIND_LICENSE_KEY AUTO_TRIAGE STARTER_PACK STORE_POSTGRES \
                 HTTPS_DOMAIN HTTPS_CA \
                 CONFIG_SECRET_KEY BOOTSTRAP_ADMIN_PASSWORD; do
          case $k in
            SO_VERIFY_SSL|ES_VERIFY_SSL) v=$([[ $SO_TLS == y ]] && echo true || echo false) ;;
            LITELLM_VERIFY_SSL)          v=$([[ $LLM_TLS == y ]] && echo true || echo false) ;;
            ANALYST_CLOUD_REDACTION)     v=$([[ $_redact == y ]] && echo true || echo '') ;;
            API_AUTH_REQUIRED)           v=$([[ $APIAUTH == y ]] && echo true || echo false) ;;
            *)                           v="${!k:-}" ;;
          esac
          # Single-quoted so a password with ` #` or `$` in it reads back whole
          # on the next host — load_conf() strips the quotes and only treats a
          # ` #` as a comment on an unquoted value.
          echo "$k='$v'"
        done
      } > "$DEFAULT_CONF"
      if [[ ${_clear_ok:-} == yes ]]; then
        # The typed yes covers this install only, so --auto stops on this file.
        ok "Saved ${DEFAULT_CONF} (chmod 600)."
        warn "./setup.sh --auto stops on this file, because the redaction is off and ${_gw_host} is not internal."
        warn "Before you reuse it, set ANALYST_CLOUD_REDACTION=true in ${DEFAULT_CONF} or name a gateway in the network."
      else
        ok "Saved ${DEFAULT_CONF} (chmod 600). Reuse it on another host with: ./setup.sh --auto"
      fi
    fi
  fi
fi

if [[ $ENVONLY -eq 1 ]]; then
  ok "env-only run: .env written; skipping cert generation, build, and start."
  exit 0
fi

# ── 3. TLS certificate ────────────────────────────────────────────────────────
hr
_cert_unnamed=""
if have_certs; then
  # A certificate from an older setup.sh can hold no name. The pair can be the
  # operator's own, so setup.sh replaces nothing. The warning comes after the
  # HTTPS domain question, because on the proxy path no client reads this pair.
  if _names=$(openssl x509 -in certs/cert.pem -noout -ext subjectAltName 2>/dev/null) \
     && [[ $_names != *DNS:* && $_names != *"IP Address:"* ]]; then
    _cert_unnamed=y
    info "Reusing existing certs/."
  else
    ok "Reusing existing certs/."
  fi
  key_readable_by_container || make_key_readable
else
  ipdef=$(hostname -I 2>/dev/null | awk '{print $1}') || true
  cert_name "$ipdef" >/dev/null || ipdef=127.0.0.1
  # A refused value is no default of the next question.
  while :; do
    ask CERT_HOST "Host IP/DNS for the TLS cert" "${CERT_HOST:-$ipdef}"
    cert_host_ok && break
    CERT_HOST=""
  done
  # The summary prints the address of the host, so a DNS answer gets it too.
  _san="$(cert_name "$CERT_HOST"),DNS:soc-ai.local"
  [[ $_san != DNS:* ]] || _san+=",$(cert_name "$ipdef")"
  mkdir -p certs
  # openssl writes to new names, so a failure leaves no half of a pair.
  if ! _ssl_out=$(openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=soc-ai" \
      -addext "subjectAltName=${_san}" \
      -keyout certs/key.pem.new -out certs/cert.pem.new 2>&1); then
    rm -f certs/key.pem.new certs/cert.pem.new
    printf '%s\n' "$_ssl_out" >&2
    die "openssl did not make the certificate. The error is above. setup.sh needs openssl 1.1.1 or later."
  fi
  mv certs/key.pem.new certs/key.pem
  mv certs/cert.pem.new certs/cert.pem
  chmod 644 certs/cert.pem   # the cert is public; the key stays as tight as uid 1000 allows
  make_key_readable
  ok "Generated self-signed certs/ for ${CERT_HOST}. Your browser warns once. Accept it."
fi

# ── 3b. HTTPS domain: the proxy path ─────────────────────────────────────────
# One question. A domain puts Caddy in front of soc-ai through
# scripts/tls-proxy.sh, which writes the proxy settings to .env and starts
# Caddy through the compose proxy profile. Blank keeps the direct path: the
# self-signed pair on 8443. The default is the domain a previous run wrote,
# so a re-run keeps the proxy path.
echo
info "HTTPS:"
_domain=$(env_readback SOC_AI_DOMAIN)
while :; do
  ask HTTPS_DOMAIN "  HTTPS domain served by Caddy (blank = self-signed on 8443)" "${HTTPS_DOMAIN:-$_domain}"
  https_domain_ok "$HTTPS_DOMAIN" && break
  # A refused value is no default of the next question.
  [[ $HTTPS_DOMAIN != "$_domain" ]] || _domain=""
  HTTPS_DOMAIN=""
done
if [[ -n $_cert_unnamed && -z ${HTTPS_DOMAIN:-} ]]; then
  warn "certs/cert.pem holds no host name. A client that verifies the certificate refuses it."
  warn "  To make a new one, move certs/cert.pem and certs/key.pem away. Run ./setup.sh again. Then run ${DC} restart soc-ai."
fi
if [[ -n ${HTTPS_DOMAIN:-} ]]; then
  # scripts/tls-proxy.sh can hold a source that HTTPS_CA has no word for: your
  # own ACME CA, or your own files. A re-run on the same domain keeps it, also
  # when a saved setup.conf names another one. Before, the re-run replaced the
  # certificate, and each client lost its trust. A source whose file is gone is
  # not kept.
  _own=""; _tls=$(env_readback SOC_AI_CADDY_TLS)
  if [[ $HTTPS_DOMAIN == "$(env_readback SOC_AI_DOMAIN)" ]]; then
    if [[ $_tls == "import acme_ca "* && -f certs/acme-ca-root.pem ]]; then
      _own="your own ACME CA"; _tls=${_tls#import acme_ca }
      PROXY_SOURCE=(acme "${_tls%% *}" certs/acme-ca-root.pem)
    elif [[ $_tls == "tls /certs/proxy-cert.pem "* && -f certs/proxy-cert.pem && -f certs/proxy-key.pem ]]; then
      _own="your own files"; PROXY_SOURCE=(certs/proxy-cert.pem certs/proxy-key.pem)
    fi
  fi
  if [[ -n $_own ]]; then
    yesno KEEP_SOURCE "Keep the certificate source of .env, ${_own}?" y
    [[ $KEEP_SOURCE == y ]] || _own=""
  fi
  # The default follows .env on a re-run: an empty SOC_AI_CADDY_TLS next to a
  # domain means Let's Encrypt. A fresh install defaults to Caddy's own CA.
  _ca_default=""
  if [[ -n $(env_readback SOC_AI_DOMAIN) && -z $(env_readback SOC_AI_CADDY_TLS) ]]; then _ca_default=auto; fi
  while [[ -z $_own ]]; do
    ask HTTPS_CA "  Certificate source: auto (Let's Encrypt) or internal (Caddy CA)" "${_ca_default:-internal}"
    https_ca_ok "$HTTPS_CA" && break
    HTTPS_CA=""
  done
  if [[ -n $_own ]]; then
    HTTPS_CA=$_own
    ok "soc-ai keeps the certificate source of .env, ${_own}. scripts/tls-proxy.sh enable changes it."
  else
    PROXY_SOURCE=("$HTTPS_CA")
  fi
fi

# The direct path starts the stack here. The proxy path builds or pulls
# first, then hands the start to scripts/tls-proxy.sh, which writes the proxy
# settings, starts Caddy and prints the trust steps. A blank domain on a box
# with the proxy path on turns it off, so Caddy never fronts a TLS listener.
start_stack(){
  if [[ -n ${HTTPS_DOMAIN:-} ]]; then
    [[ ${1:-} == --build ]] && $DC build
    info "The proxy path: Caddy serves https://${HTTPS_DOMAIN}/ with a certificate from ${HTTPS_CA}…"
    scripts/tls-proxy.sh enable "$HTTPS_DOMAIN" "${PROXY_SOURCE[@]}"
  elif [[ $(env_readback COMPOSE_PROFILES) == *proxy* ]]; then
    [[ ${1:-} == --build ]] && $DC build
    warn "The proxy path is on in .env and no HTTPS domain was given. Turning it off."
    scripts/tls-proxy.sh disable
  else
    $DC up -d ${1:-}
  fi
}

# ── 4. build + start ──────────────────────────────────────────────────────────
hr
if [[ $PREBUILT -eq 1 ]]; then
  # Pull the published release image, pinned to SOC_AI_IMAGE_TAG from .env (never
  # the mutable :latest). With the image in the local store, `up` uses it instead
  # of building. If .env carries no pin yet (e.g. the operator kept an existing
  # .env), append one now so this pull — and every future `docker compose pull` —
  # is a deliberate, versioned upgrade rather than a silent :latest ride.
  if [[ -f .env ]] && ! grep -qE '^[[:space:]]*SOC_AI_IMAGE_TAG=' .env; then
    _pin=$(resolve_release_version)
    if [[ -n $_pin ]]; then
      printf 'SOC_AI_IMAGE_TAG=%s\n' "$_pin" >> .env
      ok "Pinned SOC_AI_IMAGE_TAG=${_pin} in .env (prebuilt image; :latest is an unaudited moving target)."
    else
      warn "Couldn't resolve a release version to pin — this pull will use :latest. Set SOC_AI_IMAGE_TAG in .env to pin it."
    fi
  fi
  # A tag in the environment wins over .env for compose, so it wins here too.
  _tag=${SOC_AI_IMAGE_TAG:-$(env_readback SOC_AI_IMAGE_TAG)}
  _image="ghcr.io/nuk3s/soc-ai:${_tag:-latest}"
  # If the image isn't published yet (no release tag), the registry answers
  # `denied` — catch that and offer to build from source in the same run, so a
  # stranger who copy-pasted --prebuilt still gets to a running stack. Everything
  # up to here (config, cert) is already done, so there's nothing to redo.
  # The pull output goes to the screen and to a file, so the warning below can
  # name the real cause. Only a registry answer of "no such tag" (manifest
  # unknown) or "access denied" means the image is not there; a DNS, proxy,
  # disk or socket fault prints its own last lines. "permission denied" on the
  # Docker socket is a local fault, so it is kept out of the registry match.
  _pull_log=$(mktemp)
  _pull_rc=0
  # A pinned image that the host holds needs no pull, so an image from
  # `docker load` works on a host with no internet. The tag latest moves, so
  # setup.sh always pulls it.
  if [[ -n $_tag && $_tag != latest ]] && ${DC% compose} image inspect "$_image" >/dev/null 2>&1; then
    info "The image ${_image} is on this host. setup.sh does not pull it."
  else
    info "Pulling the prebuilt image (ghcr.io/nuk3s/soc-ai) and starting the stack…"
    $DC pull soc-ai 2>&1 | tee "$_pull_log" || _pull_rc=${PIPESTATUS[0]}
  fi
  if [[ $_pull_rc -ne 0 ]]; then
    echo
    warn "Couldn't pull the prebuilt image ${_image}."
    _pull_reg=$(grep -v -i 'permission denied' "$_pull_log" || true)
    if grep -qiE 'manifest unknown|manifest for [^ ]+ not found|requested access to the resource is denied|(registry|daemon|response): denied|^denied' <<<"$_pull_reg"; then
      warn "The registry refused this tag or holds no image for it. Check SOC_AI_IMAGE_TAG in .env against the releases page."
    else
      warn "The pull failed. The last lines of the pull output follow:"
      grep -v '^[[:space:]]*$' "$_pull_log" | tail -n 5 | sed 's/^/    /' || true
    fi
    rm -f "$_pull_log"
    # Enter does not start a build. --auto has no operator to ask, and it still
    # ends with a stack.
    _build_def=n; [[ $AUTO -eq 1 ]] && _build_def=y
    yesno BUILD_NOW "Build the image from source? The build takes about 3 minutes." "$_build_def"
    if [[ $BUILD_NOW == y ]]; then
      info "Building and starting the stack (first build pulls deps — ~3 min)…"
      start_stack --build
    else
      info "Nothing built. When you're ready, run:  ${B}./setup.sh${N}  (no --prebuilt) to build from source."
      die "no image to run yet."
    fi
  else
    rm -f "$_pull_log"
    start_stack
  fi
else
  info "Building and starting the stack (first build pulls deps — ~3 min)…"
  start_stack --build
fi
info "Waiting for the service to answer…"
# The managed block always writes SOC_AI_PORT=8443, but a keep-existing .env
# (RECFG=n) can carry a different host port — docker-compose.yml publishes
# ${SOC_AI_PORT:-8443}:8443 — so read it back last-wins rather than assume 8443,
# or this poll spins for three minutes against a port nothing listens on and
# the summary prints a URL nobody can open. The starter-pack calls and the
# summary below use the same value.
_port=$(env_readback SOC_AI_PORT); _port=${_port:-8443}
# On the proxy path every call goes through Caddy on the domain, the way a
# browser does. --resolve pins the name to this host, so DNS can lag.
if [[ -n ${HTTPS_DOMAIN:-} ]]; then
  _base="https://${HTTPS_DOMAIN}"; _resolve="--resolve ${HTTPS_DOMAIN}:443:127.0.0.1"
else
  _base="https://localhost:${_port}"; _resolve=""
fi
healthy=0
for _ in $(seq 1 60); do
  out=$(curl -fsk -m5 $_resolve "${_base}/healthz" 2>/dev/null || true)
  if [[ -n $out ]]; then ok "Up — ${out}"; healthy=1; break; fi
  sleep 3
done
if [[ $healthy -ne 1 ]]; then
  warn "Liveness check timed out — the server never answered. Two things to try, in order:"
  warn "  1. The doctor runs next — read its FAIL lines, each carries a fix."
  warn "  2. Read the container logs:"
  printf '          %s\n' "${B}${DC} logs soc-ai${N}"
fi

# Run the doctor either way — healthy or not. /healthz is a liveness probe
# (process up, DB reachable); the doctor is the fitness probe (config, store,
# SO/ES reachability, the audit-write grant, AND check_model_fitness — a real
# structured-output call against the configured analyst model). Both the
# --prebuilt and source-build routes land here, so this is the one place every
# install path ends in the same live check.
hr
info "Preflight — the doctor checks every dependency, the model's fitness, and the audit grant…"
# The doctor exits 0 on a WARN row, so the output goes to the screen and to a
# file. pipefail keeps the exit code of the doctor. A row starts with its status,
# after a color code at most.
_doctor_log=$(mktemp)
if $DC exec -T soc-ai python -m soc_ai doctor | tee "$_doctor_log"; then
  if grep -qE $'^(\e\\[[0-9;]*m)*WARN' "$_doctor_log"; then
    warn "The doctor found no FAIL line. Read each WARN line above."
  else
    ok "Preflight clean."
  fi
elif [[ -z $($DC ps -q soc-ai 2>/dev/null) ]]; then
  # `ps -q` (no -a) lists only currently-RUNNING containers for the service —
  # empty means the exec above never reached the doctor at all (build/start
  # failed, or the container crashed after the health poll), a compose-level
  # problem, not a doctor finding. Narrating that as "doctor FAIL lines" would
  # send the operator chasing fixes for checks that never ran.
  warn "Couldn't run the doctor — the soc-ai container isn't up."
  printf '        %s\n' "${B}${DC} ps${N}   /   ${B}${DC} logs soc-ai${N}"
else
  warn "Doctor reported FAIL lines above — each carries its fix."
  warn "Without the audit grant, soc-ai stops each acknowledge, escalate and comment, and the console shows the reason."
  printf '        %s\n' "${B}ssh <admin>@<so-manager> 'sudo bash -s' < scripts/setup-audit-index.sh${N}"
fi
rm -f "$_doctor_log"

# ── seed the runbook starter pack ─────────────────────────────────────────────
if [[ ${STARTER_PACK:-y} == y ]]; then
  # BOOTSTRAP_ADMIN_PASSWORD is set in this shell on a fresh configure; on a
  # keep-existing-.env run, read it back from .env (last occurrence wins, same
  # as the app itself and the test harness's env_values() helper in
  # tests/test_setup_script.py — see env_readback above).
  if [[ -z ${BOOTSTRAP_ADMIN_PASSWORD:-} && -f .env ]]; then
    BOOTSTRAP_ADMIN_PASSWORD=$(env_readback BOOTSTRAP_ADMIN_PASSWORD)
  fi
  # genpw() (base64, tr -d '/+=') only ever emits alphanumerics, so naive JSON
  # interpolation is safe for a freshly generated password — but a
  # keep-existing .env can carry a user-set password with a quote or backslash
  # in it. Escape both before they go inside the JSON string literal.
  _pw_json=${BOOTSTRAP_ADMIN_PASSWORD//\\/\\\\}
  _pw_json=${_pw_json//\"/\\\"}
  info "Installing the runbook starter pack (idempotent)…"
  jar=$(mktemp)
  # The starter-pack route sits behind require_csrf_safe (soc_ai/api/security.py):
  # ANY cookie-authenticated mutating request with no Origin/Referer matching the
  # app's own origin is rejected 403 bad_origin — curl sends neither by default.
  # Send an Origin that matches this exact request's scheme+host+port (verified
  # live against the hermetic harness: the bare call 403s without this header).
  if curl -fsk $_resolve -c "$jar" -m 10 -X POST "${_base}/api/v1/login" \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"${_pw_json}\"}" >/dev/null 2>&1 \
     && out=$(curl -fsk $_resolve -b "$jar" -m 30 -X POST "${_base}/api/v1/runbooks/starter-pack" \
        -H "Origin: ${_base}" 2>/dev/null); then
    ok "Runbook starter pack: ${out}"
  else
    warn "Couldn't install the pack automatically (changed admin password?) —"
    warn "  click 'Load starter pack' on the Runbooks page instead."
  fi
  rm -f "$jar"
fi

# ── 5. seed enrichment ────────────────────────────────────────────────────────
hr
if [[ -n ${ABUSE_CH_AUTH_KEY:-} ]]; then _seed_q="Seed enrichment data now (Tor + AWS/GCP/Azure/Cloudflare + abuse.ch)?"
else _seed_q="Seed enrichment data now (Tor + AWS/GCP/Azure/Cloudflare; abuse.ch skipped, no key)?"; fi
yesno SEED "$_seed_q" y
[[ $SEED == y ]] && { info "Seeding…"; $DC run --rm soc-ai python -m soc_ai blocklists refresh \
  || warn "Some optional feeds were skipped (see above) — non-fatal."; }

# ── 6. done ───────────────────────────────────────────────────────────────────
hr; ipshow=$(hostname -I 2>/dev/null | awk '{print $1}'); ipshow=${ipshow:-localhost}
echo
ok "${B}soc-ai is running.${N}"
if [[ -n ${HTTPS_DOMAIN:-} ]]; then
  echo "    Open:     ${C}https://${HTTPS_DOMAIN}/app${N}"
else
  echo "    Open:     ${C}https://${ipshow}:${_port}/app${N}   Accept the self-signed cert on the first visit."
fi
echo "    Sign in:  admin"
if [[ $RECFG == y && $_pw_kept == y ]]; then
  echo "    Password: unchanged."
  echo "              The first admin password is BOOTSTRAP_ADMIN_PASSWORD in .env."
elif [[ $RECFG == y ]]; then
  echo "    Password: ${B}${BOOTSTRAP_ADMIN_PASSWORD}${N}    ← save this now; change it after first login"
  [[ $FRESH_ENV -eq 1 ]] || echo "              This host had a .env before. An admin account that exists keeps its old password."
else
  echo "    Password: unchanged (your existing .env, or the first-boot logs)"
fi
echo
if [[ $PREBUILT -eq 1 ]]; then
  # setup.sh pins SOC_AI_IMAGE_TAG in .env, and compose reads the pin for the
  # pull and for the start. A tag in front of the pull alone changes only the
  # pull, so the update moves the pin in .env first (cloud review 3, I8).
  echo "    Logs:   ${DC} logs -f soc-ai      Stop: ${DC} down"
  echo "    Update: run git pull, and set SOC_AI_IMAGE_TAG in .env to the new release."
  echo "            Then run ${DC} pull soc-ai && ${DC} up -d, and read the version in /healthz."
  echo "            docs/DOCKER.md, section \"Update of a prebuilt install\", gives each step."
else
  echo "    Logs:   ${DC} logs -f soc-ai      Stop: ${DC} down      Update: git pull && ${DC} up -d --build"
fi
echo
echo "    ${B}Recommended next steps:${N}"
if [[ ${AUTO_TRIAGE:-n} == y ]]; then
  echo "      • Auto-triage is ON — a sweep runs every 5 min (≤25 alerts, high-severity+)."
  echo "        Turn it off in Settings, Triage automation, or set AUTO_TRIAGE_SCHEDULE_ENABLED=false in .env."
fi
if [[ -n ${HTTPS_DOMAIN:-} && ${HTTPS_CA:-} == internal ]]; then
  echo "      • Trust the Caddy root certificate on each client. The file is ./caddy-root.crt."
  echo "          Fedora, RHEL:    sudo cp caddy-root.crt /etc/pki/ca-trust/source/anchors/soc-ai-caddy.crt && sudo update-ca-trust"
  echo "          Debian, Ubuntu:  sudo install -m644 caddy-root.crt /usr/local/share/ca-certificates/soc-ai-caddy.crt && sudo update-ca-certificates"
  echo "          macOS:           sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt"
  echo "          Windows:         certutil -addstore -f Root caddy-root.crt"
  echo "        Browsers on those hosts trust it after a restart. Firefox needs its own import under Settings, Certificates."
fi
if [[ -n ${HTTPS_DOMAIN:-} ]]; then
  echo "      • Go back to the direct path at any time:  scripts/tls-proxy.sh disable"
fi
# `soc-ai backup` refuses a PostgreSQL store. .env names the store also when
# this install kept an existing .env and asked no store question.
if [[ $(env_readback SOC_AI_DATABASE_URL) == postgres* ]]; then
  echo "      • Back up before every upgrade. See docs/DOCKER.md, section PostgreSQL store backup."
else
  echo "      • Back up before every upgrade:  ${DC} exec soc-ai python -m soc_ai backup --out /var/lib/soc-ai/data/backups/soc-ai-backup-\$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  echo "          Then copy the archive off this host. See docs/DOCKER.md, section Backup and restore."
fi
echo "      • Schedule the blocklist refresh (feeds go stale without it):"
echo "          cp scripts/cron.d/soc-ai-blocklists.example /etc/cron.d/soc-ai-blocklists   # edit the path first"
echo "      • Schedule backups with retention — see docs/DOCKER.md → Backup and restore."
hr
