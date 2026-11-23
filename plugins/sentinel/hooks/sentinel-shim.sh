#!/usr/bin/env bash
# Freeze-proof, fail-closed PreToolUse shim (macOS / POSIX bash). Mirrors the Windows
# sentinel-shim.ps1 contract documented in Sentinel-AI:docs/system/cc-plugin.md "Hook shim"
# and the spec Sentinel-AI:docs/superpowers/specs/2026-06-29-macos-connector-design.md
# (decision 3, full freeze-proof parity).
#
# EVERY path emits exactly one POPULATED wire line — never empty stdout (an empty/bare
# wire hangs Claude Code's model loop) — and every blocking phase is bounded.
#
# The decision is the connector's own or a deny (Sentinel-AI documentation model ES step
# 4, decisions 167 (3) and 180):
#   - PRE-ACTIVATION (the activation predicate below: nothing installed) → the populated
#     "not configured" allow, as before setup.
#   - ACTIVATED or INDETERMINATE → the hook decides, or the shim DENIES: a missing
#     configuration or hook executable, a stdin read timeout, a delegation timeout, a
#     hook that died, empty stdout, and any stdout that is not a recognized, well-formed
#     PreToolUse decision (the DECISION_RE grammar below) — each a populated deny inside
#     the bounded window, spooled as a `hook-fail-closed` audit row (bounded write) where
#     the Sentinel home exists. A recognized decision is relayed byte-exact (first stdout
#     line + one LF).
#
# Stock macOS has no GNU `timeout`, so each blocking phase is bounded by a portable
# background-PID + watchdog-kill pattern (mirrors sentinel-shim.ps1's bounded stdin read
# and bounded delegation). The shim has NO unbounded operation anywhere. Unlike the
# Windows shim it does NOT rewrite the ALLOW additionalContext: the hook exe emits
# ALLOW_CONTINUATION_DIRECTIVE at the source (packages/cc-hook/src/types.ts), so a
# byte-exact relay already carries it (no jq/python/node needed).

set -u

# --- argument / env parsing -------------------------------------------------
home=""
hook_exe=""
# The delegation window, seconds: above the hook's own end-to-end deadline (9 s,
# packages/cc-hook/src/entry.ts HOOK_DEADLINE_MS) plus a cold process start, so the
# hook's attributed deny lands inside it. --delegate-timeout may only LOWER it (tests);
# nothing can raise it past what Claude Code's hook timeout allows.
DELEGATE_TIMEOUT_MAX=12
delegate_timeout=$DELEGATE_TIMEOUT_MAX
while [ "$#" -gt 0 ]; do
  case "$1" in
    --home)     home="${2:-}"; shift 2 ;;
    --hook-exe) hook_exe="${2:-}"; shift 2 ;;
    --delegate-timeout)
      case "${2:-}" in
        ''|*[!0-9]*) ;;   # not a positive integer: ignored, the default stands
        *) if [ "$2" -ge 1 ] && [ "$2" -lt "$DELEGATE_TIMEOUT_MAX" ]; then delegate_timeout="$2"; fi ;;
      esac
      shift 2 ;;
    *)          shift ;;   # ignore unknown args (forward-compat, never abort)
  esac
done

home_resolved=1
if [ -z "$home" ]; then
  if [ -n "${HOME:-}" ]; then
    home="${HOME}/.sentinel"
  else
    home="/tmp/.sentinel"; home_resolved=0   # no home: the activation state is indeterminate
  fi
fi

# Derive <arch> from uname -m: arm64->arm64, x86_64->x64. Tolerate other uname
# (e.g. MINGW on local Git Bash) by still deriving a value so the stub paths work.
if [ -z "$hook_exe" ]; then
  arch_raw="$(uname -m 2>/dev/null || echo unknown)"
  case "$arch_raw" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64)  arch="x64" ;;
    *)             arch="x64" ;;   # unknown host -> default; stub paths still function
  esac
  # Must match the name the installer places (sentinel-install.sh) and stages
  # (stage-downloads-darwin.sh): "...-darwin-<arch>.bin". A mismatch here means the
  # shim reports hook-exe-missing after a real install and denies.
  hook_exe="${home}/bin/sentinel-cc-hook-darwin-${arch}.bin"
fi

# Anchor a relative --home / --hook-exe (or HOME) to where we were started: the hook runs
# in / below (connector#31), where a relative path would name another file.
case "$home" in /* | [A-Za-z]:[\\/]*) ;; *) home="$PWD/$home" ;; esac
case "$hook_exe" in /* | [A-Za-z]:[\\/]*) ;; *) hook_exe="$PWD/$hook_exe" ;; esac

config="${home}/config.json"

# --- the activation predicate (packages/cc-hook/src/activation.ts) ------------
# The ACTIVATION ARTIFACTS are config.json and the installed hook executable. Each is
# probed without following a link: present (it exists, or it is a link — even a dangling
# one), absent (definitively not there: its nearest existing ancestor is a searchable
# directory), or unknown (cannot be classified).
#   PRE-ACTIVATION  every artifact absent                    -> the "not configured" allow
#   ACTIVATED       any artifact present                     -> the hook decides, or a deny
#   INDETERMINATE   home unresolved, or any artifact unknown -> a deny
probe_artifact() {
  if [ -e "$1" ] || [ -L "$1" ]; then echo present; return; fi
  local parent
  parent="$(dirname "$1")"
  while [ ! -e "$parent" ] && [ ! -L "$parent" ]; do
    if [ "$parent" = "/" ] || [ "$parent" = "." ]; then break; fi
    parent="$(dirname "$parent")"
  done
  if [ -d "$parent" ] && [ -x "$parent" ]; then echo absent; else echo unknown; fi
}
activation_state() {
  if [ "$home_resolved" -ne 1 ]; then echo "indeterminate home-unresolved"; return; fi
  local c h
  c="$(probe_artifact "$config")"
  h="$(probe_artifact "$hook_exe")"
  if [ "$c" = unknown ] || [ "$h" = unknown ]; then echo "indeterminate artifact-unreadable"; return; fi
  if [ "$c" = absent ] && [ "$h" = absent ]; then echo "pre-activation not-installed"; return; fi
  if [ "$c" = absent ]; then echo "activated configuration-missing"; return; fi
  if [ "$h" = absent ]; then echo "activated connector-executable-missing"; return; fi
  echo "activated configured"
}

# --- populated wires --------------------------------------------------------
# Fixed-string ALLOW wire (no JSON parsing). One trailing LF, never empty stdout.
write_allow() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"%s"}}\n' "$1"
}

# Fixed-string DENY wire, populated like the hook's own deny (reason, terminal-block
# systemMessage, mirrored additionalContext) so Claude Code's loop never hangs. $1 is a
# shim-authored ASCII reason with no quote or backslash.
write_deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s","additionalContext":"Sentinel denied this call (terminal block - do not retry with variations). Tell the user it was blocked and why, then keep going. This notice is informational, not a stopping point. Reason: %s."},"systemMessage":"<system-reminder>Sentinel policy denied this call - a TERMINAL POLICY BLOCK, not a permission prompt and not a stopping point. Do not retry this operation with variations; every retry is denied. Tell the user this call was blocked and state the reason, then continue with the rest of your task. Reason: %s.</system-reminder>"}\n' "$1" "$1" "$1"
}

# Best-effort NDJSON diagnostic; UTF-8 no-BOM (printf to a plain file). Never
# aborts the relay. Mirrors sentinel-shim.ps1's Write-ShimDiag.
diag() {
  mkdir -p "${home}/logs" 2>/dev/null || return 0
  printf '{"ts":"%s","event":"shim-delegate-failed","reason":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "${home}/logs/sentinel-shim.ndjson" 2>/dev/null || true
}

# A JSON string value taken from JSON text only when it is a short closed token — never
# a guess: anything else is "" (the caller then names the value unknown or synthetic).
json_token() {
  # $1 = JSON text, $2 = key
  local re="\"$2\"[[:space:]]*:[[:space:]]*\"([A-Za-z0-9._:-]{1,128})\""
  if [[ "$1" =~ $re ]]; then printf '%s' "${BASH_REMATCH[1]}"; fi
}

# Append one `hook-fail-closed` audit row to the hook spool (the daemon drains it), in
# the envelope the hook and daemon writers use. Bounded: the write runs in the
# background and is killed after 1 s, so a hung filesystem never holds the deny. Only
# where the Sentinel home exists (an audit path); never creates it.
spool_deny() {
  # $1 = reason, $2 = envelope text ("" when the read was partial or failed)
  [ -d "$home" ] || return 0
  local spool_dir="${home}/spool" spool_id ts tenant tool tool_use req line sp sw
  mkdir -p "$spool_dir" 2>/dev/null || return 0
  spool_id="shim-$(date -u +%s)-$$-${RANDOM}${RANDOM}"
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  tenant="$(json_token "$(head -c 65536 "$config" 2>/dev/null)" tenantId)"
  [ -n "$tenant" ] || tenant="unknown"
  tool="$(json_token "$2" tool_name)"
  tool_use="$(json_token "$2" tool_use_id)"
  if [ -n "$tool_use" ]; then req="$tool_use"; else req="synthetic-no-tool-use-id-${spool_id}"; fi
  [ -n "$tool" ] || tool="unknown"
  line="$(printf '{"spool_id":"%s","spool_written_at":"%s","row":{"tenantId":"%s","actionId":"%s","requestId":"%s","decidedAt":"%s","kind":"tool","verb":"%s","uri":"tool://unknown/%s","decision":"block","reason":"%s","policyVersion":"-","ruleId":null,"cacheHit":false,"cacheSource":null,"sessionDegraded":true,"policyLayer":"default","kernelVersion":"","kernelRuleId":null,"overrideRuleId":null,"effectivePolicyHash":"","decisionKind":"hook-fail-closed","originalDecision":"block","returnedDecision":"block","shadowTranslated":false,"tenantMode":"unknown","bootstrapModeActive":false}}' \
    "$spool_id" "$ts" "$tenant" "$spool_id" "$req" "$ts" "$tool" "$tool" "$1")"
  ( printf '%s\n' "$line" >> "${spool_dir}/unconditional-blocks.ndjson" ) </dev/null >/dev/null 2>&1 &
  sp=$!
  ( sleep 1; kill -9 "$sp" 2>/dev/null ) </dev/null >/dev/null 2>&1 &
  sw=$!
  wait "$sp" 2>/dev/null
  kill "$sw" 2>/dev/null
}

# One deny, its diagnostic and its audit row. $1 = failure token (ASCII), $2 = envelope.
deny_and_exit() {
  local st reason
  st="$(activation_state)"
  reason="sentinel-unavailable: shim-$1 - the connector could not evaluate this call; denied (connector ${st% *}: ${st#* })"
  diag "$1"
  write_deny "$reason"
  spool_deny "$reason" "${2:-}"
  exit 0
}

# The canonical PreToolUse decision the hook writes (JSON.stringify of
# packages/cc-hook/src/types.ts wrapPreToolUseDecision, fixed key order): one object
# whose hookSpecificOutput names PreToolUse and allow|deny|ask, with only the documented
# string fields, each a well-formed JSON string, at least one of them non-empty. The
# same grammar as sentinel-shim.ps1's $DecisionPattern (there the control class is
# spelled \x00-\x1F\x7F); the hook's tests hold every wire it writes to both
# (packages/cc-hook/test/shim-decision-grammar.test.ts).
JSTR='"([^"\\[:cntrl:]]|[\\]["\\/bfnrt]|[\\]u[0-9a-fA-F]{4})*"'
DECISION_RE='^[{]"hookSpecificOutput":[{]"hookEventName":"PreToolUse","permissionDecision":"(allow|deny|ask)"(,"permissionDecisionReason":'"$JSTR"')?(,"additionalContext":'"$JSTR"')?[}](,"systemMessage":'"$JSTR"')?[}]$'
POPULATED_RE=',"(permissionDecisionReason|additionalContext|systemMessage)":"[^"]'
is_decision() {
  [[ "$1" =~ $DECISION_RE ]] && [[ "$1" =~ $POPULATED_RE ]]
}

# --- bounded stdin read -----------------------------------------------------
# Claude Code writes the PreToolUse envelope then closes the hook's stdin. An
# unbounded read hangs forever if stdin is never closed, which wedges CC's
# synchronous hook-invocation loop. We read stdin in the FOREGROUND with a
# bounded `read -t` (mirrors sentinel-shim.ps1's bounded read).
#
# A BACKGROUNDED reader is WRONG here: when job control is off (the non-interactive
# hook process), bash redirects an async list's stdin from /dev/null *before any
# explicit redirection* (POSIX), so a backgrounded `cat` would read /dev/null and
# NEVER capture the real envelope — the hook would get empty stdin and govern
# nothing. `read -r -d ''` consumes the whole envelope (the NUL delimiter never
# appears, so it reads to EOF); on a stdin that never closes, `-t` fires (read
# returns > 128).
stdin_timeout=2          # seconds (~2s budget, parity with PS 2000ms)
stdin_file="$(mktemp 2>/dev/null || echo "${TMPDIR:-/tmp}/sentinel-shim-stdin.$$")"
out_file="$(mktemp 2>/dev/null || echo "${TMPDIR:-/tmp}/sentinel-shim-out.$$")"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() { rm -f "$stdin_file" "$out_file" 2>/dev/null || true; }
trap cleanup EXIT

envelope=""
IFS= read -r -d '' -t "$stdin_timeout" envelope
read_rc=$?

state="$(activation_state)"
if [ "${state%% *}" = "pre-activation" ]; then
  # Nothing is installed: Sentinel does not govern this machine yet (NORMAL; no diagnostic).
  write_allow 'Sentinel not configured - allowed.'
  exit 0
fi

if [ "$read_rc" -gt 128 ]; then
  # Timed out: stdin opened but never closed (no envelope, no EOF). Partial bytes never
  # attribute the row.
  deny_and_exit 'stdin-read-timeout' ''
fi
# read_rc 0 (NUL seen) or 1 (EOF reached) -> envelope holds the full input.

case "$state" in
  indeterminate*) deny_and_exit 'activation-indeterminate' "$envelope" ;;
  "activated configuration-missing") deny_and_exit 'configuration-missing' "$envelope" ;;
  "activated connector-executable-missing") deny_and_exit 'hook-exe-missing' "$envelope" ;;
esac

# Persist the envelope for the hook's stdin; delegation uses an explicit
# `< "$stdin_file"`, so the hook's background redirection is correct (unlike a bare
# async read).
printf '%s' "$envelope" > "$stdin_file"

# --- bounded delegation -----------------------------------------------------
# Run the hook exe in the background, feeding the captured envelope on stdin and
# capturing its stdout to a temp file (stderr -> /dev/null so it can never mix into the
# relay). Watchdog-kill after delegate_timeout. Relay only the FIRST stdout line, and
# only when it is a recognized decision.
#
# The watchdog signals "timed out" via a marker file (robust against the wait/kill race)
# and escalates SIGTERM -> SIGKILL so a child that ignores TERM (or whose `sleep`
# survives) is still reaped within the budget.
killed_marker="${out_file}.killed"

# The hook runs in /, never in the project directory Claude Code starts us in
# (connector#31): a Bun-compiled hook loads .env / bunfig.toml from its cwd, and the daemon
# it spawns inherits that cwd. $hook_exe and the temp files are absolute (above). `exec`
# keeps $! the hook's own PID for the watchdog; a failed cd never runs the hook here — it
# leaves empty stdout, which denies below like any other empty stdout.
( cd / && exec "$hook_exe" ) < "$stdin_file" > "$out_file" 2>/dev/null &
hook_pid=$!
# The watchdog holds NONE of the shim's standard streams (sentinel-connector#41). It
# would otherwise inherit the shim's stdout — the pipe Claude Code reads the decision
# from — and so would its `sleep`, which the `kill "$dwatch_pid"` below does not reach:
# that orphaned `sleep` kept the pipe open up to delegate_timeout seconds after the shim
# printed its decision and exited, and a current Claude Code refused the hook output and
# blocked every tool call. Only the shim itself writes to stdout.
(
  sleep "$delegate_timeout"
  if kill -0 "$hook_pid" 2>/dev/null; then
    : > "$killed_marker"
    kill "$hook_pid" 2>/dev/null
    sleep 1
    kill -9 "$hook_pid" 2>/dev/null
  fi
) </dev/null >/dev/null 2>&1 &
dwatch_pid=$!

if wait "$hook_pid" 2>/dev/null; then
  hook_rc=0
else
  hook_rc=$?
fi
# Stop the watchdog (it may still be sleeping if the hook finished naturally).
kill "$dwatch_pid" 2>/dev/null
wait "$dwatch_pid" 2>/dev/null
timed_out=0
[ -f "$killed_marker" ] && timed_out=1
rm -f "$killed_marker" 2>/dev/null || true

if [ "$timed_out" -eq 1 ]; then
  deny_and_exit "hook-timeout-${delegate_timeout}000" "$envelope"
fi

# A SIGTERM/SIGKILL exit (>128) without the watchdog firing still means no clean
# decision was produced.
if [ "$hook_rc" -gt 128 ]; then
  deny_and_exit 'delegate-threw' "$envelope"
fi

# Empty stdout -> deny + hook-exited-<code>-no-stdout diagnostic.
if [ ! -s "$out_file" ]; then
  deny_and_exit "hook-exited-${hook_rc}-no-stdout" "$envelope"
fi

# Relay the FIRST stdout line byte-exact + a single trailing LF — only a recognized,
# well-formed PreToolUse decision (Sentinel-AI documentation model decision 180 (2)).
# `head -n 1` strips at the first LF; we re-add exactly one.
first_line="$(head -n 1 "$out_file")"
if [ -z "$first_line" ]; then
  deny_and_exit "hook-exited-${hook_rc}-no-stdout" "$envelope"
fi
if ! is_decision "$first_line"; then
  deny_and_exit 'hook-output-unrecognized' "$envelope"
fi
printf '%s\n' "$first_line"
exit 0
