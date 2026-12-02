#!/usr/bin/env bash
#
# sentinel-setup.sh — macOS onboarding WRITER (install-token exchange + bound config).
#
# Usage (install token is read from $SENTINEL_INSTALL_TOKEN or stdin — NEVER argv,
# so it cannot leak into `ps`/shell history). --endpoint is MANDATORY and has no
# default (no endpoint, no setup): the console's Install page renders the command with
# --endpoint <its own origin>, so the token is exchanged where it was issued.
#   SENTINEL_INSTALL_TOKEN=tok sentinel-setup.sh --endpoint URL [--home DIR] [--daemon-path PATH] [--force]
#   printf %s "$tok" | sentinel-setup.sh --endpoint URL ...
#
# Zero-dependency: runs on stock macOS bash with no third-party tools required.

# --- pure helpers (sourceable; defined before set -euo pipefail so the test
#     can source them without the main body running) ---------------------------

# json_escape <str> — produces a JSON-safe string value (without surrounding quotes).
# Escape order is critical: backslash FIRST (so introduced backslashes aren't re-doubled),
# then double-quote, then the three plausible control chars (tab, CR, newline).
# Full \u00XX escaping of all C0 control chars is out of scope — these fields are
# single-line identifiers (token, device-id, hostname); tab/CR/newline are the
# only realistic cases.
# Uses awk so the entire input is processed as one record (no line-by-line mangling),
# which is portable to BSD awk (macOS) and GNU awk / Git Bash.
json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { RS=""; ORS="" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      gsub(/\n/, "\\n")
      print
    }
  '
}

# json_str_field <file> <key> — extracts a flat top-level string field value.
# Matches: "key" : "value" where value contains no embedded double-quotes
# (apiKey/tenantId/installationId are flat strings; apiKey is a JWT with dots,
# dashes, underscores — no embedded quotes).
# Returns empty string if the key is absent.
json_str_field() { sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n1; }

# --- the posture (Sentinel-AI Shadow mode semantics, decision A) -------------------------------
# The exchange response's posture is verified, with the hook script's own verifier and keyring,
# for the credential just bound (tenant, installation, endpoint) and stored as
# ~/.sentinel/posture.json (0600) by the daemon's compare-and-set on issuedAt, so the first
# developer operation already holds it. Nothing verifies, or the keyring is empty: nothing is
# stored, and setup is exactly as before.
# BEGIN POSTURE KEYRING (generated: node scripts/gen-posture-keyring.mjs; never edit by hand)
RT_POSTURE_KEYS='posture-production-2026-11-a=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgRfxwny/qUBZmOUYAOfe95rvLzMQt10jUFCk5zO1yyt7o0XGL32PmwdERiDp424eBD2cA4FExNdrzrkI1u8e3g==@eu1.runtrust.ai posture-staging-2026-11-a=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqK3nBB2+AfbPoJavVWSXSj2CdrosQsSzh/k9/tccd1VhIKsArZ5jawD3Wiy7xgF90lz+H+1WaDhgQcZ7+0FQHQ==@sentinel-staging.runtrust.ai'
# END POSTURE KEYRING
RT_POSTURE_ENV=/usr/bin/env
RT_POSTURE_OPENSSL=/usr/bin/openssl
RT_POSTURE_OD=/usr/bin/od
RT_POSTURE_RM=/bin/rm
RT_POSTURE_MV=/bin/mv
RT_POSTURE_CHMOD=/bin/chmod

# BEGIN POSTURE VERIFY (one text in the hook script, the fleet wrapper and command, and the setup script; scripts/gen-posture-keyring.mjs copies it)
# The verdict is made in memory: the key, the signature and the signing input reach openssl only
# on inherited pipes (process substitution), never as a file another process could replace
# between the parse and the verdict, and every tool on the way is an absolute path run with an
# empty environment (RT_POSTURE_ENV -i: no OPENSSL_CONF, nothing of the session's).

# base64url text ($1) decoded to stdout; returns 1 on an invalid length.
rt_posture_b64d() {
  local s="$1"
  s="${s//-/+}"; s="${s//_//}"
  case $(( ${#s} % 4 )) in 1) return 1 ;; 2) s="$s==" ;; 3) s="$s=" ;; esac
  printf '%s' "$s" | "$RT_POSTURE_ENV" -i "$RT_POSTURE_OPENSSL" base64 -d -A 2>/dev/null
}

# One DER INTEGER (hex) from a 32-byte big-endian value (hex).
rt_posture_der_int() {
  local h="$1"
  while [ "${#h}" -gt 2 ] && [ "${h:0:2}" = 00 ]; do h="${h:2}"; done
  case "${h:0:1}" in [89abcdef]) h="00$h" ;; esac
  printf '02%02x%s' "$(( ${#h} / 2 ))" "$h"
}

# 0 when the posture-file text $1 ({"posture","lastAcceptedIssuedAt"}) holds a posture that
# verifies as full shadow for tenant $2 and installation $3 with a key of endpoint $4's
# environment (a key's hosts name the endpoint's host), issued no earlier than the text's floor
# and than $6 (a floor handed down, digits only: it can only raise the text's; anything else
# refuses); 1 otherwise. With $5 = any, 0 for any posture that verifies, full shadow or not (the
# installers' check before they store one). On 0, RT_POSTURE_JWS, RT_POSTURE_ISSUED_AT and
# RT_POSTURE_FULL_SHADOW (true|false) hold the verified posture. Bounded: a few openssl and od
# runs, no network, no file written.
rt_posture_verify_text() {
  local text="$1" tenant="$2" installation="$3" endpoint="$4" mode="${5:-}" minfloor="${6:-}" host re h p s header payload kid fs ia floor entry k rest b64 hex r q seq der fmt i out
  RT_POSTURE_JWS=''; RT_POSTURE_ISSUED_AT=''; RT_POSTURE_FULL_SHADOW=''
  [ -n "$RT_POSTURE_KEYS" ] && [ -n "$tenant" ] && [ -n "$installation" ] && [ "${#text}" -le 16384 ] || return 1
  re='^https://([a-z0-9.-]+)(:[0-9]+)?(/.*)?$'
  [[ "$endpoint" =~ $re ]] || return 1
  host="${BASH_REMATCH[1]}"
  [ -x "$RT_POSTURE_ENV" ] && [ -x "$RT_POSTURE_OPENSSL" ] && [ -x "$RT_POSTURE_OD" ] || return 1
  re='"posture"[[:space:]]*:[[:space:]]*"([A-Za-z0-9_-]+)[.]([A-Za-z0-9_-]+)[.]([A-Za-z0-9_-]+)"'
  [[ "$text" =~ $re ]] || return 1
  h="${BASH_REMATCH[1]}"; p="${BASH_REMATCH[2]}"; s="${BASH_REMATCH[3]}"
  header="$(rt_posture_b64d "$h")" || return 1
  re='^[{]"alg":"ES256","kid":"([A-Za-z0-9._-]{1,128})","typ":"sentinel-posture[+]jws"[}]$'
  [[ "$header" =~ $re ]] || return 1
  kid="${BASH_REMATCH[1]}"
  payload="$(rt_posture_b64d "$p")" || return 1
  re='^[{]"v":1,"tenantId":"([^"\\]{1,128})","installationId":"([^"\\]{1,64})","fullShadow":(true|false),"policyVersion":"[^"\\]{1,128}",("effectivePolicyHash":"[a-f0-9]{64}",)?"issuedAt":([0-9]{1,16}),"keyId":"([^"\\]{1,128})"[}]$'
  [[ "$payload" =~ $re ]] || return 1
  [ "${BASH_REMATCH[1]}" = "$tenant" ] && [ "${BASH_REMATCH[2]}" = "$installation" ] && [ "${BASH_REMATCH[6]}" = "$kid" ] || return 1
  fs="${BASH_REMATCH[3]}"; ia="${BASH_REMATCH[5]}"
  [ "$fs" = true ] || [ "$mode" = any ] || return 1
  re='"lastAcceptedIssuedAt"[[:space:]]*:[[:space:]]*([0-9]{1,16})'
  [[ "$text" =~ $re ]] || return 1
  floor="${BASH_REMATCH[1]}"
  if [ -n "$minfloor" ]; then
    re='^[0-9]{1,16}$'
    [[ "$minfloor" =~ $re ]] || return 1
    [ "$minfloor" -le "$floor" ] || floor="$minfloor"
  fi
  [ "$ia" -ge "$floor" ] || return 1
  b64=''
  for entry in $RT_POSTURE_KEYS; do
    k="${entry%%=*}"; rest="${entry#*=}"
    if [ "$k" = "$kid" ]; then
      case ",${rest##*@}," in *",$host,"*) b64="${rest%@*}" ;; esac
    fi
  done
  [ -n "$b64" ] || return 1
  hex="$(rt_posture_b64d "$s" | "$RT_POSTURE_ENV" -i "$RT_POSTURE_OD" -An -v -tx1 2>/dev/null)" || return 1
  hex="${hex//[!0-9a-f]/}"
  [ "${#hex}" -eq 128 ] || return 1
  r="$(rt_posture_der_int "${hex:0:64}")"; q="$(rt_posture_der_int "${hex:64:64}")"
  seq="$r$q"; der="30$(printf '%02x' "$(( ${#seq} / 2 ))")$seq"; fmt=''
  for (( i = 0; i < ${#der}; i += 2 )); do fmt="$fmt\\$(printf '%03o' "$(( 16#${der:i:2} ))")"; done
  out="$(printf '%s' "$h.$p" | "$RT_POSTURE_ENV" -i "$RT_POSTURE_OPENSSL" dgst -sha256 \
    -verify <(printf -- '-----BEGIN PUBLIC KEY-----\n%s\n%s\n-----END PUBLIC KEY-----\n' "${b64:0:64}" "${b64:64}") \
    -signature <(printf "$fmt") 2>/dev/null)" || return 1
  [ "$out" = 'Verified OK' ] || return 1
  RT_POSTURE_JWS="$h.$p.$s"; RT_POSTURE_ISSUED_AT="$ia"; RT_POSTURE_FULL_SHADOW="$fs"
  return 0
}

# rt_posture_verify_text over the posture file in the Sentinel home $1, read once into memory;
# $2 to $6 as there.
rt_posture_full_shadow() {
  local text=''
  RT_POSTURE_JWS=''; RT_POSTURE_ISSUED_AT=''; RT_POSTURE_FULL_SHADOW=''
  [ -n "$1" ] && [ -f "$1/posture.json" ] && [ -r "$1/posture.json" ] || return 1
  IFS= read -r -d '' -t 2 -n 16385 text < "$1/posture.json"
  rt_posture_verify_text "$text" "$2" "$3" "$4" "${5:-}" "${6:-}"
}

# The highest issuedAt a posture file ($1) records, or 0 when it records none.
rt_posture_floor() {
  local text='' re='"lastAcceptedIssuedAt"[[:space:]]*:[[:space:]]*([0-9]{1,16})'
  if [ -f "$1" ] && [ -r "$1" ]; then IFS= read -r -d '' -t 2 -n 16385 text < "$1"; fi
  if [[ "$text" =~ $re ]]; then printf '%s' "${BASH_REMATCH[1]}"; else printf '0'; fi
}

# An installer's store (the daemon's rule, full-shadow.ts): the posture string $2, from an
# onboarding response, verified in memory for tenant $3, installation $4 and endpoint $5 (full
# shadow or not) against the floor of the directory $1's posture.json, then written there, mode
# $6 (and owner $7, when given), by compare-and-set on issuedAt: never over a newer posture, and
# the floor only rises. 0 when it stored; 1 when it stored nothing (no keyring, no posture, any
# failure), leaving the file as it was.
rt_posture_store() {
  local dir="$1" jws="$2" floor now tmp re='^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$'
  [ -n "$RT_POSTURE_KEYS" ] && [ -n "$dir" ] && [ -d "$dir" ] || return 1
  [ "${#jws}" -le 4096 ] && [[ "$jws" =~ $re ]] || return 1
  floor="$(rt_posture_floor "$dir/posture.json")"
  rt_posture_verify_text "{\"posture\":\"$jws\",\"lastAcceptedIssuedAt\":$floor}" "$3" "$4" "$5" any || return 1
  now="$(rt_posture_floor "$dir/posture.json")"
  [ "$RT_POSTURE_ISSUED_AT" -ge "$now" ] || return 1
  [ "$now" -ge "$RT_POSTURE_ISSUED_AT" ] || now="$RT_POSTURE_ISSUED_AT"
  tmp="$dir/.posture.json.$$"
  ( umask 077 && printf '{"posture":"%s","lastAcceptedIssuedAt":%s}\n' "$RT_POSTURE_JWS" "$now" > "$tmp" ) </dev/null 2>/dev/null || return 1
  { [ -z "${7:-}" ] || "$RT_POSTURE_CHOWN" "$7" "$tmp" </dev/null 2>/dev/null; } &&
    "$RT_POSTURE_CHMOD" "$6" "$tmp" </dev/null 2>/dev/null &&
    "$RT_POSTURE_MV" -f "$tmp" "$dir/posture.json" </dev/null 2>/dev/null && return 0
  "$RT_POSTURE_RM" -f "$tmp" </dev/null 2>/dev/null
  return 1
}
# END POSTURE VERIFY

# sentinel_endpoint_normalize <url> — the endpoint rule (Mac connector install, decisions 14
# and 15): an absolute http(s) URL whose host is DNS labels (letters, digits, hyphens; no
# leading or trailing hyphen; at most 63 chars each) with an optional :port; no user info,
# query or fragment; no whitespace or control character anywhere; an optional path. IPv4 and
# bracketed IPv6 literals are refused — they have no DNS label, and the host's first label is
# the `environment` this install writes on every decision. Stricter than the gateway's own
# rule for its SENTINEL_PUBLIC_ENDPOINT (sentinel-server auth-reenroll.ts checks the first
# label's charset and refuses IP literals; this also refuses user info, query/fragment, other
# schemes and malformed labels) — every plan environment's value passes both.
# Prints the URL with its trailing slashes removed; returns 1 with the reason on stderr.
# Bash builtins only (bash 3.2 on stock macOS: the patterns live in variables).
sentinel_endpoint_normalize() {
  local url="$1" rest hostport host port
  local label_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
  local ipv4_re='^[0-9]+(\.[0-9]+){3}$'
  local port_re='^[0-9]{1,5}$'
  case "$url" in
    *[[:space:][:cntrl:]]*) echo "endpoint must not contain whitespace or control characters: '$url'" >&2; return 1 ;;
  esac
  case "$url" in
    http://* | https://*) ;;
    *) echo "endpoint must be an absolute http(s):// URL, got '$url'" >&2; return 1 ;;
  esac
  rest="${url#*://}"
  case "$rest" in
    *\?* | *\#*) echo "endpoint must not carry a query or fragment: '$url'" >&2; return 1 ;;
  esac
  hostport="${rest%%/*}"
  case "$hostport" in
    *@*) echo "endpoint must not carry user info: '$url'" >&2; return 1 ;;
    \[*) echo "endpoint host is an IP literal and has no DNS label: '$url' — use a hostname" >&2; return 1 ;;
  esac
  host="${hostport%%:*}"
  port=""
  [ "$hostport" = "$host" ] || port="${hostport#*:}"
  if [ -z "$host" ] || ! [[ "$host" =~ $label_re ]]; then
    echo "endpoint host must be a hostname of DNS labels (letters, digits, hyphens): '$url'" >&2; return 1
  fi
  if [[ "$host" =~ $ipv4_re ]]; then
    echo "endpoint host is an IP literal and has no DNS label: '$url' — use a hostname" >&2; return 1
  fi
  if [ "$hostport" != "$host" ]; then
    if ! [[ "$port" =~ $port_re ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
      echo "endpoint port must be 1-65535: '$url'" >&2; return 1
    fi
  fi
  while [ "${url%/}" != "$url" ]; do url="${url%/}"; done
  printf '%s\n' "$url"
}

# sentinel_environment_label <url> — the endpoint host's first DNS label, lowercased: the
# `environment` this install writes (decision 14: eu1 / sentinel-staging / localhost, verbatim
# from the host — no lookup table, no default). Call with a normalized endpoint.
sentinel_environment_label() {
  local host="${1#*://}"
  host="${host%%/*}"; host="${host%%:*}"; host="${host%%.*}"
  printf '%s\n' "$host" | tr '[:upper:]' '[:lower:]'
}

# --- main body (runs only when executed directly, not when sourced for tests) -
if [ "${BASH_SOURCE[0]:-$0}" = "${0}" ]; then
  set -euo pipefail

  endpoint=""
  home="${HOME:-/tmp}/.sentinel"
  daemon_path=""

  die() { echo "sentinel-setup: $1" >&2; exit 1; }

  force=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --endpoint | --home | --daemon-path)
        # A value flag with no value is a message, not a silent exit (shift 2 would fail
        # under set -e with nothing said).
        [ "$#" -ge 2 ] || die "$1 needs a value"
        case "$1" in
          --endpoint)    endpoint="$2" ;;
          --home)        home="$2" ;;
          --daemon-path) daemon_path="$2" ;;
        esac
        shift 2 ;;
      --force)         force=1; shift ;;
      *)               echo "sentinel-setup: unknown argument: $1" >&2; exit 2 ;;
    esac
  done

  # --- 0. the endpoint: mandatory, validated, before anything is read or written --------
  # No default (decision 15). Refused here, the script has touched nothing: no home dir,
  # no salt file, no token read.
  [ -n "$endpoint" ] || die "no endpoint given — copy the command from your console's Install page"
  endpoint="$(sentinel_endpoint_normalize "$endpoint")" \
    || die "the --endpoint is not a usable address — copy the command from your console's Install page"

  # Token from env, else stdin. NEVER from argv: a CLI arg would leak the single-use
  # token into `ps` output and shell history. (SentinelCore.psm1 takes -InstallToken
  # as a SecureString-adjacent param; bash has no equivalent, so env/stdin is the
  # safe analogue.)
  install_token="${SENTINEL_INSTALL_TOKEN:-}"
  if [ -z "$install_token" ]; then
    [ -t 0 ] && die "no install token: set SENTINEL_INSTALL_TOKEN or pipe the token on stdin"
    IFS= read -r install_token || true
  fi
  # The token is one word. A wrapping pair of quotes (the console's command pasted as-is)
  # is stripped; whitespace means the whole command line was handed over as the token —
  # refused before the exchange, so a mangled paste never burns the single-use token.
  case "$install_token" in
    \'*\') install_token="${install_token#\'}"; install_token="${install_token%\'}" ;;
    \"*\") install_token="${install_token#\"}"; install_token="${install_token%\"}" ;;
  esac
  case "$install_token" in
    *[[:space:]]* | --*) die "the install token must be a single word — paste the command from your console's Install page as one line" ;;
  esac
  [ -n "$install_token" ] || die "an install token is required (SENTINEL_INSTALL_TOKEN env or stdin)"

  # --- 1b. reinstall guard (--force) -----------------------------------------------
  # Runs BEFORE any device-identity computation or salt-file creation so that a
  # refused reinstall is a true no-op (touches nothing in $home except the config
  # read, which is read-only). If config.json already exists and is bound (non-empty
  # tenantId), abort unless --force was passed. This prevents accidental token
  # re-exchange on a configured machine. With --force the exchange proceeds and the
  # config is overwritten.
  if [ -f "$home/config.json" ]; then
    existing_tenant="$(json_str_field "$home/config.json" tenantId)"
    if [ -n "$existing_tenant" ] && [ "$force" -eq 0 ]; then
      die "already configured for tenant '$existing_tenant'; re-run with --force to reinstall"
    fi
  fi

  # --- device identity (mirrors SentinelCore.psm1 Get-SentinelDeviceId) -----------
  # Primary:  deviceId = 'dev-' + sha256( hostname NUL IOPlatformUUID )
  # Fallback: when ioreg yields no IOPlatformUUID (VM, CI, broken ioreg), derive
  #           deviceId from a persisted random salt at $home/device-salt (created
  #           once at 0600, reused on every subsequent run → stable across re-runs).
  #           deviceId = 'dev-' + sha256( hostname NUL salt )
  # When IOPlatformUUID IS present the salt file is never created or read.
  mkdir -p "$home"
  device_hostname="$(hostname 2>/dev/null || echo unknown)"
  platform_uuid="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformUUID/{print $4}')"

  if [ -n "$platform_uuid" ]; then
    # Primary path: use the hardware UUID.
    device_id="dev-$(printf '%s\0%s' "$device_hostname" "$platform_uuid" | shasum -a 256 | awk '{print $1}')"
  else
    # Fallback path: read or generate a persisted salt.
    salt_file="$home/device-salt"
    if [ -f "$salt_file" ]; then
      device_salt="$(cat "$salt_file")"
    else
      # Generate a random hex salt (zero-dep: /dev/urandom + shasum).
      device_salt="$(head -c 32 /dev/urandom | shasum -a 256 | awk '{print $1}')"
      # Write at 0600 BEFORE populating: open with restrictive umask so there is
      # no window where the file exists but is world-readable.
      ( umask 177 && printf '%s' "$device_salt" > "$salt_file" )
      chmod 600 "$salt_file"
    fi
    device_id="dev-$(printf '%s\0%s' "$device_hostname" "$device_salt" | shasum -a 256 | awk '{print $1}')"
  fi

  # default daemon path matches the installer's placement
  arch="$(uname -m 2>/dev/null || echo unknown)"
  case "$arch" in arm64 | aarch64) arch="arm64" ;; x86_64 | amd64) arch="x64" ;; *) arch="x64" ;; esac
  [ -n "$daemon_path" ] || daemon_path="$home/bin/sentinel-cc-daemon-darwin-${arch}.bin"

  # --- 2. exchange the install token -----------------------------------------------
  req="$(mktemp)"; resp="$(mktemp)"
  cfg_tmp=""  # will be set below; initialise here so the trap sees a defined variable
  trap 'rm -f "$req" "$resp" "$cfg_tmp"' EXIT
  chmod 600 "$req" "$resp"

  # Build the request body by concatenation with json_escape on each value.
  # Token comes from env/stdin (never argv) — stored in $install_token shell var.
  # The 600 temp keeps the token off `ps` (it is never passed as an argument).
  tok_esc="$(json_escape "$install_token")"
  did_esc="$(json_escape "$device_id")"
  hn_esc="$(json_escape "$device_hostname")"
  printf '{"installToken":"%s","deviceId":"%s","deviceHostname":"%s"}' \
    "$tok_esc" "$did_esc" "$hn_esc" > "$req"

  # On a failed transfer curl still prints the -w slot (000) and exits non-zero; the
  # override below keeps the code a single 000 (an appended one would read 000000).
  http="$(curl -sS -o "$resp" -w '%{http_code}' --max-time 30 \
    -X POST "${endpoint%/}/v1/install/exchange" \
    -H 'Content-Type: application/json' --data @"$req")" || http="000"
  case "$http" in
    200) ;;
    401) die "the install token was not recognised by $endpoint: expired, already used, or issued by a different RunTrust console — use the command from the console that issued it" ;;
    000) die "could not reach $endpoint (no HTTP response) — check the address and your network, then re-run the command from your console's Install page" ;;
    *)   die "install-token exchange failed at $endpoint (HTTP $http) — 429=rate-limited" ;;
  esac

  # Parse the response using the zero-dep json_str_field helper.
  api_key="$(json_str_field "$resp" apiKey)"
  tenant_id="$(json_str_field "$resp" tenantId)"
  installation_id="$(json_str_field "$resp" installationId)"
  [ -n "$api_key" ] && [ -n "$tenant_id" ] || die "exchange response missing apiKey/tenantId"

  # --- 3. bind the endpoint the service reports (Windows parity: SentinelCore.psm1
  #     Invoke-SentinelSetup binds the response's endpoint). The exchange response's
  #     `endpoint` is the gateway's own SENTINEL_PUBLIC_ENDPOINT; when present it is bound,
  #     validated like --endpoint, and a difference is said on stderr. Absent or unusable,
  #     the already-validated --endpoint is bound — the single-use token is spent by now, so
  #     refusing here would burn it (code review L1); the unusable value is warned about.
  #     The environment label is the BOUND host's first DNS label, so config.json's endpoint
  #     and environment can never disagree (decision 21).
  resp_endpoint="$(json_str_field "$resp" endpoint)"
  bound_endpoint="$endpoint"
  if [ -n "$resp_endpoint" ]; then
    if resp_norm="$(sentinel_endpoint_normalize "$resp_endpoint")"; then
      bound_endpoint="$resp_norm"
      [ "$bound_endpoint" = "$endpoint" ] \
        || echo "sentinel-setup: warning: binding to $bound_endpoint (the address the service reports), not --endpoint $endpoint" >&2
    else
      echo "sentinel-setup: warning: the service at $endpoint reports an endpoint that is not a usable address ('$resp_endpoint'); binding to --endpoint $endpoint instead" >&2
    fi
  fi
  environment="$(sentinel_environment_label "$bound_endpoint")"

  # --- 4. write the full bound config (0600, temp-then-rename) ---------------------
  # config.json holds the JWT (apiKey). Create the temp with 0600 BEFORE writing
  # the secret (no os.open mode arg in bash → use umask 077 in a subshell to create
  # the file, then write, then chmod 600, then mv -f). endpoint and environment are the
  # bound values from step 3.
  # apiKey is kept in a shell var (never on argv); all values are json_escaped.
  mkdir -p "$home/bin"
  cfg_tmp="$home/.config.json.tmp.$$"

  # Create the temp file at 0600 before writing the secret.
  ( umask 077 && : > "$cfg_tmp" )
  chmod 600 "$cfg_tmp"

  ep_esc="$(json_escape "$bound_endpoint")"
  env_esc="$(json_escape "$environment")"
  ak_esc="$(json_escape "$api_key")"
  tid_esc="$(json_escape "$tenant_id")"
  dp_esc="$(json_escape "$daemon_path")"
  iid_esc="$(json_escape "$installation_id")"
  did2_esc="$(json_escape "$device_id")"
  hn2_esc="$(json_escape "$device_hostname")"

  printf '{
  "endpoint": "%s",
  "tenantId": "%s",
  "apiKey": "%s",
  "daemonPath": "%s",
  "environment": "%s",
  "installationId": "%s",
  "deviceId": "%s",
  "deviceHostname": "%s"
}\n' \
    "$ep_esc" "$tid_esc" "$ak_esc" "$dp_esc" "$env_esc" "$iid_esc" "$did2_esc" "$hn2_esc" > "$cfg_tmp"

  chmod 600 "$cfg_tmp"
  mv -f "$cfg_tmp" "$home/config.json"

  # The response's posture, verified for this credential, before the first developer
  # operation (decision A). Never fatal: nothing stored is today's setup.
  posture="$(json_str_field "$resp" posture)"
  if [ -n "$posture" ] && rt_posture_store "$home" "$posture" "$tenant_id" "$installation_id" "$bound_endpoint" 600; then
    echo "sentinel-setup: stored the tenant posture (full shadow: $RT_POSTURE_FULL_SHADOW) in $home/posture.json"
  fi

  # Do NOT echo apiKey. Tenant + installation are safe to print for operator confirmation.
  echo "sentinel-setup: bound to tenant '$tenant_id' (installation $installation_id) at $bound_endpoint (environment $environment)"
  echo "sentinel-setup: wrote $home/config.json (chmod 600). Restart Claude Code so the hook spawns the daemon."
fi
