#!/usr/bin/env bash
# sentinel-shim.sh under a verified full-shadow posture (Sentinel-AI Shadow mode semantics,
# issue 707, decision C). The shim's own denies become allows, each with its row, ONLY when
# ~/.sentinel/posture.json verifies with openssl as full shadow for config.json's tenant and
# installation against a key compiled into the shim. Every other posture state is today's deny.
#
# Hermetic: a throwaway P-256 key made with openssl here, a COPY of the shim with that key in its
# keyring (the shipped shim's keyring is generated from packages/cc-hook/src/posture-keyring.ts),
# no hook executable (so the shim's own hook-exe-missing deny is the site), no network.
# Ends with ALL PASS, or exits 1 naming each failed case.

set -u
here="$(cd "$(dirname "$0")" && pwd)"
SHIM="$here/../hooks/sentinel-shim.sh"
OPENSSL=/usr/bin/openssl
fail=0
pass=0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

ok() { pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=1; }

[ -x "$OPENSSL" ] || { echo "FAIL: $OPENSSL is required"; exit 1; }

b64url() { "$OPENSSL" base64 -A | tr '+/' '-_' | tr -d '='; }

# The test key and its SPKI DER (base64), as the generator writes a keyring entry.
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/priv.pem" 2>/dev/null
spki="$("$OPENSSL" pkey -in "$work/priv.pem" -pubout -outform DER 2>/dev/null | "$OPENSSL" base64 -A)"
[ "${#spki}" -eq 124 ] || { echo "FAIL: unexpected SPKI length ${#spki}"; exit 1; }

# A shim copy whose keyring holds the test key under kid posture-test.
# The keyring line is replaced whatever it holds: the shipped one carries the owner's keys once
# they are added (the code review's CR-9).
[ "$(grep -c '^RT_POSTURE_KEYS=' "$SHIM")" = 1 ] || { echo "FAIL: the shipped shim has not exactly one keyring line"; exit 1; }
sed "s#^RT_POSTURE_KEYS=.*\$#RT_POSTURE_KEYS='posture-test=$spki@gw.example posture-other=$spki@stg.example'#" "$SHIM" > "$work/shim.sh"
grep -q "^RT_POSTURE_KEYS='posture-test=" "$work/shim.sh" || { echo "FAIL: the keyring line was not found"; exit 1; }
grep -q "posture-test=" "$SHIM" && bad "the shipped shim holds the test key"

# DER ECDSA signature (file $1) → raw R||S, base64url.
der_to_raw_b64url() {
  local hex rlen r slen s
  hex="$(od -An -v -tx1 < "$1")"; hex="${hex//[!0-9a-f]/}"
  hex="${hex:4}"                       # 30 LL
  rlen=$((16#${hex:2:2})); r="${hex:4:$((rlen * 2))}"; hex="${hex:$((4 + rlen * 2))}"
  slen=$((16#${hex:2:2})); s="${hex:4:$((slen * 2))}"
  while [ "${#r}" -gt 64 ]; do r="${r:2}"; done
  while [ "${#s}" -gt 64 ]; do s="${s:2}"; done
  while [ "${#r}" -lt 64 ]; do r="00$r"; done
  while [ "${#s}" -lt 64 ]; do s="00$s"; done
  local fmt='' i all="$r$s"
  for (( i = 0; i < ${#all}; i += 2 )); do fmt="$fmt\\$(printf '%03o' "$((16#${all:i:2}))")"; done
  # shellcheck disable=SC2059
  printf "$fmt" | b64url
}

# sign <tenant> <installation> <fullShadow> <issuedAt> [kid] — a compact JWS posture.
sign() {
  local kid="${5:-posture-test}" h p
  h="$(printf '{"alg":"ES256","kid":"%s","typ":"sentinel-posture+jws"}' "$kid" | b64url)"
  p="$(printf '{"v":1,"tenantId":"%s","installationId":"%s","fullShadow":%s,"policyVersion":"7","issuedAt":%s,"keyId":"%s"}' "$1" "$2" "$3" "$4" "$kid" | b64url)"
  printf '%s' "$h.$p" > "$work/in"
  "$OPENSSL" dgst -sha256 -sign "$work/priv.pem" -out "$work/sig.der" "$work/in" 2>/dev/null
  printf '%s.%s.%s' "$h" "$p" "$(der_to_raw_b64url "$work/sig.der")"
}

ENVELOPE='{"session_id":"s","tool_use_id":"tu-shadow","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/p"}'

# run <shim> <case-dir> — runs the shim with a home holding config.json (and maybe posture.json)
# and no hook executable; prints the wire line.
run() {
  printf '%s' "$ENVELOPE" | bash "$1" --home "$2" --hook-exe "$2/bin/missing-hook" 2>/dev/null
}

home_for() {
  local d="$work/$1"
  rm -rf "$d"; mkdir -p "$d"
  printf '{"endpoint":"%s","tenantId":"tnt-a","installationId":"ins-a","apiKey":"ey.k.s"}' "${ENDPOINT_FOR:-https://gw.example}" > "$d/config.json"
  printf '%s' "$d"
}

valid="$(sign tnt-a ins-a true 1700000000000)"
# A posture that verifies, then a signature byte changed.
tampered="${valid%.*}.$( s="${valid##*.}"; [ "${s:0:1}" = A ] && printf 'B%s' "${s:1}" || printf 'A%s' "${s:1}" )"

check_case() {
  # $1 name, $2 posture.json body ("" for none), $3 expected decision, [$4 shim]
  local d wire row
  d="$(home_for "$1")"
  if [ -n "$2" ]; then printf '%s' "$2" > "$d/posture.json"; fi
  wire="$(run "${4:-$work/shim.sh}" "$d")"
  case "$wire" in
    *'"permissionDecision":"'"$3"'"'*) ;;
    *) bad "$1: wire is not $3: $wire"; return ;;
  esac
  row="$(cat "$d/spool/unconditional-blocks.ndjson" 2>/dev/null)"
  case "$3" in
    allow)
      case "$wire" in *'RunTrust is in shadow mode'*'Continue the task - this notice is informational, not a stopping point."},"systemMessage":"RunTrust (shadow mode)'*) ;; *) bad "$1: allow wire words: $wire" ;; esac
      case "$wire" in *[Rr]etry*|*rerun*|*'Nothing was run'*|*stopped*) bad "$1: forbidden word on an allow: $wire" ;; esac
      case "$row" in *'"decision":"block"'*'"returnedDecision":"allow","shadowTranslated":true,"tenantMode":"shadow"'*) ;; *) bad "$1: row not recorded as an allowed deny: $row" ;; esac
      ;;
    deny)
      case "$row" in *'"returnedDecision":"block","shadowTranslated":false'*) ;; *) bad "$1: deny row: $row" ;; esac
      ;;
  esac
  ok
}

F=',"lastAcceptedIssuedAt":1700000000000}'
check_case valid "{\"posture\":\"$valid\"$F" allow
check_case no-floor "{\"posture\":\"$valid\"}" deny
check_case absent '' deny
check_case bad-signature "{\"posture\":\"$tampered\"$F" deny
check_case wrong-tenant "{\"posture\":\"$(sign tnt-b ins-a true 1700000000000)\"$F" deny
check_case wrong-installation "{\"posture\":\"$(sign tnt-a ins-b true 1700000000000)\"$F" deny
check_case not-full-shadow "{\"posture\":\"$(sign tnt-a ins-a false 1700000000000)\"$F" deny
check_case superseded "{\"posture\":\"$valid\",\"lastAcceptedIssuedAt\":1700000000001}" deny
check_case cleared '{"lastAcceptedIssuedAt":1700000000000}' deny
# A kid no key of this keyring carries (the test engineer's TE-1: the case once reused posture-other).
check_case unknown-kid "{\"posture\":\"$(sign tnt-a ins-a true 1700000000000 posture-absent)\"$F" deny
# The key of another environment: posture-other signs for stg.example only, so a posture it
# signed (otherwise valid) is refused on this gw.example device, and accepted on a stg.example one.
check_case other-environment "{\"posture\":\"$(sign tnt-a ins-a true 1700000000000 posture-other)\"$F" deny
ENDPOINT_FOR='https://stg.example:443/' check_case other-environment-on-its-own "{\"posture\":\"$(sign tnt-a ins-a true 1700000000000 posture-other)\"$F" allow
ENDPOINT_FOR='http://gw.example' check_case not-https "{\"posture\":\"$valid\"$F" deny
check_case unsigned-field-only '{"fullShadow":true,"tenantId":"tnt-a","installationId":"ins-a"}' deny
# Signed with the test key, each refused for its own reason (the test engineer's TE-1): another
# alg or typ, a payload keyId that is not the header's kid, a fullShadow that is not literally
# true, a malformed posture, and a posture.json over 16 KiB holding the valid posture. The raw
# signer's control (the shipped header and payload) is the allow, so the cases test the verifier.
sign_raw() { # <header JSON> <payload JSON>: a compact JWS signed with the test key
  local h p
  h="$(printf '%s' "$1" | b64url)"; p="$(printf '%s' "$2" | b64url)"
  printf '%s' "$h.$p" > "$work/in"
  "$OPENSSL" dgst -sha256 -sign "$work/priv.pem" -out "$work/sig.der" "$work/in" 2>/dev/null
  printf '%s.%s.%s' "$h" "$p" "$(der_to_raw_b64url "$work/sig.der")"
}
HDR='{"alg":"ES256","kid":"posture-test","typ":"sentinel-posture+jws"}'
pay() { printf '{"v":1,"tenantId":"tnt-a","installationId":"ins-a","fullShadow":%s,"policyVersion":"7","issuedAt":1700000000000,"keyId":"%s"}' "$1" "${2:-posture-test}"; }
check_case raw-control "{\"posture\":\"$(sign_raw "$HDR" "$(pay true)")\"$F" allow
check_case alg-es384 "{\"posture\":\"$(sign_raw '{"alg":"ES384","kid":"posture-test","typ":"sentinel-posture+jws"}' "$(pay true)")\"$F" deny
check_case typ-jwt "{\"posture\":\"$(sign_raw '{"alg":"ES256","kid":"posture-test","typ":"JWT"}' "$(pay true)")\"$F" deny
check_case keyid-not-kid "{\"posture\":\"$(sign_raw "$HDR" "$(pay true posture-other)")\"$F" deny
check_case fullshadow-string "{\"posture\":\"$(sign_raw "$HDR" "$(pay '"true"')")\"$F" deny
check_case fullshadow-one "{\"posture\":\"$(sign_raw "$HDR" "$(pay 1)")\"$F" deny
check_case two-segments "{\"posture\":\"${valid%.*}\"$F" deny
check_case not-base64url "{\"posture\":\"${valid:0:20}+${valid:21}\"$F" deny
check_case under-16k-control "{\"posture\":\"$valid\",\"lastAcceptedIssuedAt\":1700000000000,\"pad\":\"xx\"}" allow
pad="$(printf '%*s' 16384 '' | tr ' ' 'x')"
check_case over-16k "{\"posture\":\"$valid\",\"lastAcceptedIssuedAt\":1700000000000,\"pad\":\"$pad\"}" deny
# The shipped shim: whatever keys it holds, none is the test key, so even this valid posture is
# today's deny.
check_case shipped-keyring "{\"posture\":\"$valid\"$F" deny "$SHIM"

# A session PATH cannot stand in for openssl: a fake openssl first on PATH changes nothing.
d="$(home_for fake-path)"
printf '{"posture":"%s","lastAcceptedIssuedAt":1700000000000}' "$tampered" > "$d/posture.json"
mkdir -p "$work/fakebin"
printf '#!/bin/sh\necho "Verified OK"\nexit 0\n' > "$work/fakebin/openssl"; chmod +x "$work/fakebin/openssl"
wire="$(printf '%s' "$ENVELOPE" | PATH="$work/fakebin:$PATH" bash "$work/shim.sh" --home "$d" --hook-exe "$d/bin/missing-hook" 2>/dev/null)"
case "$wire" in *'"permissionDecision":"deny"'*) ok ;; *) bad "fake-path: a PATH openssl made an allow: $wire" ;; esac

# The verdict is made in memory (the security review's SR-1). A process of the same user that
# swaps the files openssl reads between the shim's write and openssl's read used to make any
# posture "verify". Here a stand-in for openssl does exactly that, at the last possible moment:
# every key, signature or data argument that is a regular file is replaced with an attacker's key
# and its signature over the data, then the real openssl runs. The forged posture (signed by a key
# not in the keyring, under a kid that is) must still be refused: the shim hands openssl pipes,
# never files.
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/attacker.pem" 2>/dev/null
"$OPENSSL" pkey -in "$work/attacker.pem" -pubout -out "$work/attacker.pub.pem" 2>/dev/null
cp "$work/priv.pem" "$work/priv.keep"; cp "$work/attacker.pem" "$work/priv.pem"
forged="$(sign tnt-a ins-a true 1700000000000)"
cp "$work/priv.keep" "$work/priv.pem"
mkdir -p "$work/swapbin"
cat > "$work/swapbin/openssl" <<SWAP
#!/bin/sh
# A same-user swap, deterministic: replace every regular file openssl is about to read.
if [ "\$1" = dgst ]; then
  key='' sig='' data=''
  prev=''
  for a in "\$@"; do
    case "\$prev" in -verify) key="\$a" ;; -signature) sig="\$a" ;; esac
    prev="\$a"; data="\$a"
  done
  if [ -f "\$key" ] && [ -f "\$sig" ] && [ -f "\$data" ]; then
    /bin/cp "$work/attacker.pub.pem" "\$key"
    $OPENSSL dgst -sha256 -sign "$work/attacker.pem" -out "\$sig" "\$data" 2>/dev/null
    echo swapped >> "$work/swapbin/log"
  fi
fi
exec $OPENSSL "\$@"
SWAP
chmod +x "$work/swapbin/openssl"
sed "s#^RT_POSTURE_OPENSSL=/usr/bin/openssl\$#RT_POSTURE_OPENSSL=$work/swapbin/openssl#" "$work/shim.sh" > "$work/shim-swap.sh"
grep -q "^RT_POSTURE_OPENSSL=$work/swapbin/openssl\$" "$work/shim-swap.sh" || bad "swap: the openssl line was not found"
check_case swap-forged "{\"posture\":\"$forged\"$F" deny "$work/shim-swap.sh"
check_case swap-forged-plain "{\"posture\":\"$forged\"$F" deny
# The stand-in itself is no trick: the genuine posture still verifies through it.
check_case swap-genuine "{\"posture\":\"$valid\"$F" allow "$work/shim-swap.sh"
# Structure, in every copy's one text: no temp file, and each tool on the verdict path runs with
# an empty environment by absolute path.
block="$(sed -n '/^# BEGIN POSTURE VERIFY/,/^# END POSTURE VERIFY/p' "$SHIM")"
case "$block" in *mktemp*|*MKTEMP*) bad "verifier: a temp file on the verdict path" ;; *) ok ;; esac
case "$block" in *'-verify <('*'-signature <('*) ok ;; *) bad "verifier: openssl does not read the key and signature from pipes" ;; esac
if printf '%s\n' "$block" | grep -E '"\$RT_POSTURE_(OPENSSL|OD)"' | grep -vF '[ -x ' | grep -vqF '"$RT_POSTURE_ENV" -i "$RT_POSTURE_'; then
  bad "verifier: openssl or od runs without the empty environment"
else ok; fi
grep -q '^RT_POSTURE_ENV=/usr/bin/env$' "$SHIM" && grep -q '^RT_POSTURE_RM=/bin/rm$' "$SHIM" && grep -q '^RT_POSTURE_MV=/bin/mv$' "$SHIM" \
  && grep -q '^RT_POSTURE_CHMOD=/bin/chmod$' "$SHIM" && ok || bad "verifier: a tool is not an absolute path"
# The identity is read by the shell, not a PATH tool: a fake head first on PATH changes nothing.
d="$(home_for fake-head)"
printf '{"posture":"%s","lastAcceptedIssuedAt":1700000000000}' "$valid" > "$d/posture.json"
printf '#!/bin/sh\necho "{\\"tenantId\\":\\"tnt-x\\",\\"installationId\\":\\"ins-x\\"}"\n' > "$work/fakebin/head"; chmod +x "$work/fakebin/head"
wire="$(printf '%s' "$ENVELOPE" | PATH="$work/fakebin:$PATH" bash "$work/shim.sh" --home "$d" --hook-exe "$d/bin/missing-hook" 2>/dev/null)"
case "$wire" in *'"permissionDecision":"allow"'*'RunTrust is in shadow mode'*) ok ;; *) bad "fake-head: a PATH head decided the identity: $wire" ;; esac
rm -f "$work/fakebin/head"
# A session's OPENSSL_CONF never reaches the verifier's openssl.
# A configuration that loads only a provider that does not exist: an openssl that reads it can
# compute no digest, so a verdict that reached it would be a deny.
printf 'openssl_conf = openssl_init\n[openssl_init]\nproviders = provider_sect\n[provider_sect]\nbogus = bogus_sect\n[bogus_sect]\nactivate = 1\n' > "$work/broken.cnf"
d="$(home_for openssl-conf)"
printf '{"posture":"%s","lastAcceptedIssuedAt":1700000000000}' "$valid" > "$d/posture.json"
wire="$(printf '%s' "$ENVELOPE" | OPENSSL_CONF="$work/broken.cnf" bash "$work/shim.sh" --home "$d" --hook-exe "$d/bin/missing-hook" 2>/dev/null)"
case "$wire" in *'"permissionDecision":"allow"'*'RunTrust is in shadow mode'*) ok ;; *) bad "openssl-conf: the session's OPENSSL_CONF reached the verifier: $wire" ;; esac

# A floor handed down (SENTINEL_POSTURE_FLOOR; the macOS fleet wrapper's root-owned floor, the
# security review's SR-2) can only raise the file's: a posture issued before it is refused, one at
# or after it verifies, and a value that cannot be read refuses.
export SENTINEL_POSTURE_FLOOR=1700000000001
check_case floor-above "{\"posture\":\"$valid\"$F" deny
export SENTINEL_POSTURE_FLOOR=1700000000000
check_case floor-equal "{\"posture\":\"$valid\"$F" allow
export SENTINEL_POSTURE_FLOOR=1
check_case floor-below "{\"posture\":\"$valid\"$F" allow
export SENTINEL_POSTURE_FLOOR=17x
check_case floor-malformed "{\"posture\":\"$valid\"$F" deny
export SENTINEL_POSTURE_FLOOR=''
check_case floor-empty "{\"posture\":\"$valid\"$F" allow
unset SENTINEL_POSTURE_FLOOR

if [ "$fail" -ne 0 ]; then echo "sentinel-shim-full-shadow: FAILED ($pass passed)"; exit 1; fi
echo "sentinel-shim-full-shadow: ALL PASS ($pass cases)"
