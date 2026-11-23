#!/usr/bin/env bash
# plugins/sentinel/test/sentinel-shim.test.sh — mirrors sentinel-shim.Tests.ps1
set -u
SHIM="$(cd "$(dirname "$0")/../hooks" && pwd)/sentinel-shim.sh"
fails=0
assert_match(){ printf '%s' "$1" | grep -q -- "$2" || { echo "FAIL: expected /$2/ in: $1"; fails=$((fails+1)); }; }
envl='{"tool_name":"Read","tool_use_id":"toolu_shim01","tool_input":{}}'
mkstub(){ # $1 path, $2 the exact line the stub prints
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" '"'"'%s'"'"'\n' "$2" > "$1"; chmod +x "$1"
}
activated_home(){ local h; h="$(mktemp -d)"; mkdir -p "$h/bin"; printf '%s' '{"tenantId":"tnt-shim"}' > "$h/config.json"; echo "$h"; }

# 1) PRE-ACTIVATION — nothing installed (no config.json, no hook executable) -> populated
#    allow + exit 0, no diagnostic, no spool row.
home="$(mktemp -d)"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home")"; rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: exit $rc"; fails=$((fails+1)); }
assert_match "$out" '"permissionDecision":"allow"'
assert_match "$out" 'not configured'
[ -f "$home/logs/sentinel-shim.ndjson" ] && { echo "FAIL: pre-setup logged a diagnostic"; fails=$((fails+1)); }
[ -e "$home/spool" ] && { echo "FAIL: pre-setup wrote a spool"; fails=$((fails+1)); }

# 2) ACTIVATED, hook executable missing -> populated DENY + hook-exe-missing diagnostic +
#    a hook-fail-closed spool row attributed to the payload's tool_use_id (decision 180 (1)).
home="$(activated_home)"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home")"; rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: exit $rc"; fails=$((fails+1)); }
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$out" 'shim-hook-exe-missing'
assert_match "$out" '"systemMessage":"<system-reminder>'
assert_match "$(cat "$home/logs/sentinel-shim.ndjson" 2>/dev/null)" 'hook-exe-missing'
row="$(cat "$home/spool/unconditional-blocks.ndjson" 2>/dev/null)"
assert_match "$row" '"decisionKind":"hook-fail-closed"'
assert_match "$row" '"requestId":"toolu_shim01"'
assert_match "$row" '"tenantId":"tnt-shim"'
assert_match "$row" '"verb":"Read"'
assert_match "$row" '"returnedDecision":"block"'

# 2b) ACTIVATED, configuration missing (the hook executable is installed) -> DENY.
home="$(mktemp -d)"; mkdir -p "$home/bin"
mkstub "$home/bin/sentinel-cc-hook-darwin-x64.bin" '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x"}}'
cp "$home/bin/sentinel-cc-hook-darwin-x64.bin" "$home/bin/sentinel-cc-hook-darwin-arm64.bin"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home")"
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$out" 'configuration-missing'
assert_match "$(cat "$home/spool/unconditional-blocks.ndjson" 2>/dev/null)" '"tenantId":"unknown"'

# 2c) INDETERMINATE — an artifact that cannot be classified (the Sentinel home is a
#     regular file) -> DENY; positive control: the same home as a directory is pre-activation.
base="$(mktemp -d)"; printf 'x' > "$base/.sentinel"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$base/.sentinel")"
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$out" 'indeterminate'
rm -f "$base/.sentinel"; mkdir "$base/.sentinel"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$base/.sentinel")"
assert_match "$out" 'not configured'

# 2d) A dangling link where config.json belongs is PRESENT (activated), never absent.
home="$(mktemp -d)"
if ln -s "$home/nowhere" "$home/config.json" 2>/dev/null && [ -L "$home/config.json" ]; then
  out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home")"
  assert_match "$out" '"permissionDecision":"deny"'
fi

# 3) BYTE-EXACT relay of a real deny: stdout MUST equal "<deny>\n" exactly (file+cmp,
#    NOT command substitution which strips trailing bytes); stderr never in stdout.
home="$(activated_home)"
stub="$home/bin/stub-hook"; deny='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"stub"}}'
printf '#!/usr/bin/env bash\nprintf "log-line\\n" 1>&2\nprintf "%%s\\n" '"'"'%s'"'"'\n' "$deny" > "$stub"; chmod +x "$stub"
{ printf '%s' "$deny"; printf '\n'; } > "$home/expected.txt"   # exactly <deny> + one LF
printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$stub" > "$home/out.txt" 2> "$home/err.txt"
cmp -s "$home/out.txt" "$home/expected.txt" || { echo "FAIL: relay not byte-exact"; echo "  got : $(od -An -tx1 "$home/out.txt" | tail -2)"; fails=$((fails+1)); }
grep -q 'log-line' "$home/out.txt" && { echo "FAIL: stderr leaked into stdout"; fails=$((fails+1)); }
[ -e "$home/spool" ] && { echo "FAIL: a relayed decision wrote a shim spool row"; fails=$((fails+1)); }

# 4) bounded delegation: hung hook -> populated DENY + timeout diagnostic within budget.
#    (--delegate-timeout lowers the 12 s window for the test; it can never raise it.)
home="$(activated_home)"
slow="$home/bin/slow-hook"; printf '#!/usr/bin/env bash\nsleep 11\necho "{}"\n' > "$slow"; chmod +x "$slow"
start=$(date +%s); out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$slow" --delegate-timeout 2)"; end=$(date +%s)
[ $((end-start)) -lt 6 ] || { echo "FAIL: delegation not bounded (${start}->${end})"; fails=$((fails+1)); }
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$(cat "$home/logs/sentinel-shim.ndjson" 2>/dev/null)" 'hook-timeout-2000'
assert_match "$(cat "$home/spool/unconditional-blocks.ndjson" 2>/dev/null)" 'shim-hook-timeout-2000'
grep -q '^DELEGATE_TIMEOUT_MAX=12$' "$SHIM" || { echo "FAIL: the delegation window is not 12 s"; fails=$((fails+1)); }
grep -qF '[ "$2" -lt "$DELEGATE_TIMEOUT_MAX" ]' "$SHIM" \
  || { echo "FAIL: --delegate-timeout is not clamped below the window"; fails=$((fails+1)); }

# 5) empty-stdout hook -> populated DENY + hook-exited diagnostic.
home="$(activated_home)"
empty="$home/bin/empty-hook"; printf '#!/usr/bin/env bash\nexit 0\n' > "$empty"; chmod +x "$empty"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$empty")"
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$(cat "$home/logs/sentinel-shim.ndjson" 2>/dev/null)" 'no-stdout'

# 6) BOUNDED STDIN READ (no-unbounded-op parity): stdin stays open with no data -> the
#    shim self-terminates within budget: a DENY once activated (the row never attributes
#    partial bytes: its requestId is synthetic) ...
home="$(activated_home)"
ehook="$home/bin/echo-hook"; mkstub "$ehook" "$deny"
start=$(date +%s)
bash "$SHIM" --home "$home" --hook-exe "$ehook" < <(sleep 10) > "$home/o6.txt" 2>/dev/null
end=$(date +%s)
[ $((end-start)) -lt 6 ] || { echo "FAIL: stdin read not bounded ($((end-start))s)"; fails=$((fails+1)); }
assert_match "$(cat "$home/o6.txt")" '"permissionDecision":"deny"'
assert_match "$(cat "$home/logs/sentinel-shim.ndjson" 2>/dev/null)" 'stdin-read'
assert_match "$(cat "$home/spool/unconditional-blocks.ndjson" 2>/dev/null)" '"requestId":"synthetic-no-tool-use-id-'
# ... and the populated allow before activation.
home="$(mktemp -d)"
bash "$SHIM" --home "$home" < <(sleep 10) > "$home/o6b.txt" 2>/dev/null
assert_match "$(cat "$home/o6b.txt")" 'not configured'

# 7) ENVELOPE REACHES THE HOOK (regression: a backgrounded reader gets /dev/null
#    when job control is off, so the hook used to receive EMPTY stdin and govern
#    nothing). The stub copies its stdin to a file and answers a valid deny.
home="$(activated_home)"
rstub="$home/bin/relay-hook"
cat > "$rstub" <<STUB
#!/usr/bin/env bash
cat > "$home/seen.txt"
printf '%s\n' '$deny'
STUB
chmod +x "$rstub"
out="$(printf '%s' '{"tool_name":"Bash","tool_input":{"x":1}}' | bash "$SHIM" --home "$home" --hook-exe "$rstub")"
assert_match "$out" '"permissionDecision":"deny"'
assert_match "$(cat "$home/seen.txt" 2>/dev/null)" '"tool_name":"Bash"'

# 8) THE HOOK RUNS OUTSIDE THE PROJECT (connector#31): Claude Code starts the shim in the
#    project dir, and a Bun-compiled hook loads .env / bunfig.toml from its cwd. The shim must
#    start the hook in /, which users cannot write. The stub records its pwd.
home="$(activated_home)"; mkdir -p "$home/hostile project"
cstub="$home/bin/cwd-hook"
printf '#!/usr/bin/env bash\npwd > "%s"\nprintf "{}\\n"\n' "$home/cwd.txt" > "$cstub"; chmod +x "$cstub"
(cd "$home/hostile project" && printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$cstub" > /dev/null)
got="$(cat "$home/cwd.txt" 2>/dev/null)"
[ "$got" = "/" ] || { echo "FAIL: hook cwd is '$got', want /"; fails=$((fails+1)); }

# 10) A RELATIVE --hook-exe still runs the hook (code review, FIX-31 round 1): the path is
#     taken relative to where the shim was started, before the hook runs in /.
home="$(activated_home)"
rdeny='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"relative"}}'
mkstub "$home/bin/rel-hook" "$rdeny"
out="$(cd "$home" && printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe bin/rel-hook)"
assert_match "$out" '"permissionDecisionReason":"relative"'

# 9) The Windows shim's equivalent (sentinel-shim.ps1 — its Pester suite runs locally only,
#    so this static check is its CI guard): the hook's ProcessStartInfo runs in System32,
#    read from the OS ([Environment]::SystemDirectory), never from an environment variable.
PS1="$(dirname "$SHIM")/sentinel-shim.ps1"
grep -qF '$psi.WorkingDirectory = [Environment]::SystemDirectory' "$PS1" \
  || { echo "FAIL: sentinel-shim.ps1 does not set \$psi.WorkingDirectory = [Environment]::SystemDirectory"; fails=$((fails+1)); }

# 11) THE WATCHDOG KILLS THE HOOK ITSELF (FIX-31 test-engineer pass): the hook starts as
#     `( cd / && exec "$hook_exe" )`, and the `exec` keeps $! the hook's own PID. On a bash that
#     forks the subshell's last command, a dropped exec leaves $! the subshell's: the watchdog
#     kills that and the timed-out hook lives on. bash 5.2 (this suite's CI bash) elides the
#     fork, so there only the static check can see a dropped exec; macOS's /bin/bash 3.2, which
#     hooks.darwin.json runs, predates the elision — the behavioural check is for it.
home="$(activated_home)"
survived="$home/hook-survived"
printf '#!/usr/bin/env bash\nsleep 4\n: > "%s"\n' "$survived" > "$home/bin/hung-hook"; chmod +x "$home/bin/hung-hook"
printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$home/bin/hung-hook" --delegate-timeout 2 > /dev/null
sleep 3   # the shim returns at ~2 s; a hook it failed to kill writes its marker at 4 s
[ -f "$survived" ] && { echo "FAIL: the watchdog did not kill the timed-out hook"; fails=$((fails+1)); }
grep -qF '( cd / && exec "$hook_exe" )' "$SHIM" \
  || { echo 'FAIL: sentinel-shim.sh does not start the hook as ( cd / && exec "$hook_exe" )'; fails=$((fails+1)); }

# 12) STDOUT REACHES END-OF-STREAM PROMPTLY (sentinel-connector#41): with a hook that
#     answers at once, the shim's stdout must close within a moment of the decision. The
#     watchdog `( sleep 3; ... ) &` used to inherit the shim's stdout, and the `sleep` the
#     kill of the watchdog leaves behind held Claude Code's pipe open ~3 s after the shim
#     exited — a current Claude Code then refused the hook output and blocked every tool.
#     `| cat` returns only when every holder of the pipe's write end has closed it, so the
#     elapsed time IS the time to end-of-stream. SECONDS is whole seconds (bash 3.2 has no
#     sub-second clock): the defect reads 2 or 3, a prompt close 0 or 1.
home="$(activated_home)"
fast="$home/bin/fast-hook"; mkstub "$fast" "$deny"
start=$SECONDS
printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$fast" | cat > "$home/eof-out.txt"
elapsed=$((SECONDS - start))
[ "$elapsed" -lt 2 ] || { echo "FAIL: the shim's stdout stayed open ${elapsed}s after the decision (#41)"; fails=$((fails+1)); }
assert_match "$(cat "$home/eof-out.txt")" '"permissionDecision":"deny"'
# ... and on a shim-originated deny, whose bounded spool write runs its own watchdog.
home="$(activated_home)"
start=$SECONDS
printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$home/bin/absent-hook" | cat > "$home/eof-deny.txt"
elapsed=$((SECONDS - start))
[ "$elapsed" -lt 2 ] || { echo "FAIL: a shim deny held stdout ${elapsed}s (#41)"; fails=$((fails+1)); }
assert_match "$(cat "$home/eof-deny.txt")" '"permissionDecision":"deny"'
# The watchdogs keep none of the shim's standard streams (the static half: a later edit
# must not drop the redirect even on a bash where the behavioural case above is timing-blind).
[ "$(grep -cF ') </dev/null >/dev/null 2>&1 &' "$SHIM")" -ge 3 ] \
  || { echo 'FAIL: sentinel-shim.sh watchdogs do not redirect their stdin, stdout and stderr'; fails=$((fails+1)); }

# 13) ONLY A RECOGNIZED, WELL-FORMED DECISION IS RELAYED (decision 180 (2)): any other
#     first stdout line is a populated deny with a hook-output-unrecognized row.
home="$(activated_home)"
i=0
while IFS= read -r bad; do
  i=$((i+1))
  mkstub "$home/bin/bad-$i" "$bad"
  out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$home/bin/bad-$i")"
  if ! { printf '%s' "$out" | grep -q '"permissionDecision":"deny"' && printf '%s' "$out" | grep -q 'shim-hook-output-unrecognized'; }; then
    echo "FAIL: unrecognized output #$i relayed: $bad -> $out"; fails=$((fails+1))
  fi
done <<'BAD'
{}
not json at all
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allowx","additionalContext":"x"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":""}}
{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"allow","additionalContext":"x"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x"},"continue":false}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x","updatedInput":{"command":"x"}}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"a"b"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"x"}} trailing
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x"}}{"hookSpecificOutput":{}}
 {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x"}}
{"hookSpecificOutput":{"permissionDecision":"allow","hookEventName":"PreToolUse","additionalContext":"x"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"bad \q escape"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"bad \u12 escape"}}
Sentinel: allowed
BAD
# A raw control character (a TAB) inside a string is not JSON.
printf '#!/usr/bin/env bash\nprintf '"'"'{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"a\\tb"}}\\n'"'"'\n' > "$home/bin/ctl-hook"; chmod +x "$home/bin/ctl-hook"
out="$(printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$home/bin/ctl-hook")"
assert_match "$out" 'shim-hook-output-unrecognized'
# Positive controls: every shape the hook writes is relayed byte-exact.
while IFS= read -r good; do
  i=$((i+1))
  mkstub "$home/bin/good-$i" "$good"
  printf '%s' "$envl" | bash "$SHIM" --home "$home" --hook-exe "$home/bin/good-$i" > "$home/good-$i.txt"
  printf '%s\n' "$good" > "$home/good-$i.exp"
  cmp -s "$home/good-$i.txt" "$home/good-$i.exp" || { echo "FAIL: recognized decision #$i not relayed byte-exact: $good"; fails=$((fails+1)); }
done <<'GOOD'
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"Sentinel: allowed. Continue the task - this notice is informational, not a stopping point."}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"sentinel-bypassed: x","additionalContext":"y"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"r","additionalContext":"c"},"systemMessage":"<system-reminder>s</system-reminder>"}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"sentinel: unconditional-block — pattern 1 \"q\" \\ — \n","additionalContext":"c"},"systemMessage":"s"}
GOOD

if [ "$fails" -eq 0 ]; then echo "ALL PASS"; exit 0; else echo "$fails FAILED"; exit 1; fi
