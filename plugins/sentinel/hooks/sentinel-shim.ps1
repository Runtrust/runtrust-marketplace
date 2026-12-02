[CmdletBinding()]
param(
  [string]$SentinelHome,
  [string]$HookExe,
  # TEST-ONLY: never passed by CC's hooks.json command line; forces the scrub fail-open path for the Pester fail-open test.
  [switch]$SelfTestScrubThrow,
  # TEST-ONLY: lowers the delegation window (never raises it past $DelegateWindowMaxMs).
  [int]$DelegateTimeoutMs = 0
)
# Freeze-proof, fail-closed PreToolUse shim. EVERY path emits exactly one populated wire
# line — never empty stdout (an empty/bare wire hangs CC's model loop) — and every phase is
# bounded. See Sentinel-AI:docs/system/cc-plugin.md.
#
# The decision is the connector's own or a deny (Sentinel-AI documentation model ES step 4,
# decisions 167 (3) and 180):
#   - PRE-ACTIVATION (Get-SentinelActivation: nothing installed) -> the populated "not
#     configured" allow, as before setup.
#   - VERIFIED FULL SHADOW (Sentinel-AI Shadow mode semantics, decision C): each deny below
#     is instead an allow with the same row (returned decision allow, shadow-translated, mode
#     shadow), when the Sentinel home's posture.json verifies as full shadow for this device
#     (Test-PostureFullShadow). Otherwise:
#   - ACTIVATED or INDETERMINATE -> the hook decides, or the shim DENIES: a missing
#     configuration or hook executable, a stdin read timeout or error, a delegation
#     timeout, empty stdout, an exception, and any stdout that is not a recognized,
#     well-formed PreToolUse decision ($DecisionPattern) — each a populated deny inside the
#     bounded window, spooled as a `hook-fail-closed` audit row (bounded write) where the
#     Sentinel home exists. A recognized DENY/ASK is relayed exactly (+ one LF); a
#     recognized ALLOW carries the continuation directive.
$ErrorActionPreference = 'Continue'   # hook logs to stderr; must not abort the relay

# FIX 1: Force UTF-8 (no BOM) for the relay round-trip. Decoding of the hook's
# stdout bytes is governed by ProcessStartInfo.StandardOutputEncoding (set to
# $utf8NoBom below); [Console]::OutputEncoding governs how [Console]::Out.Write
# re-encodes back to bytes. Both must be UTF-8 for round-trip fidelity of
# non-ASCII characters (e.g. em-dash U+2014 in permissionDecisionReason on the
# unconditional-block path). $OutputEncoding is kept for any future PS-native
# capture but no longer drives the relay path.
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding = $utf8NoBom

# The delegation window: above the hook's own end-to-end deadline (9 s,
# packages/cc-hook/src/entry.ts HOOK_DEADLINE_MS) plus a cold process start, so the hook's
# attributed deny lands inside it. -DelegateTimeoutMs may only LOWER it (tests).
$DelegateWindowMaxMs = 12000
$windowMs = $DelegateWindowMaxMs
if ($DelegateTimeoutMs -ge 1 -and $DelegateTimeoutMs -lt $DelegateWindowMaxMs) { $windowMs = $DelegateTimeoutMs }

$homeResolved = $true
if (-not $SentinelHome -or $SentinelHome -eq '') {
  $base = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($env:HOME) { $env:HOME } else { $HOME }
  if (-not $base) { $base = [System.IO.Path]::GetTempPath(); $homeResolved = $false }
  $SentinelHome = Join-Path $base '.sentinel'
}
if (-not $HookExe -or $HookExe -eq '') {
  # PS 5.1 Join-Path takes only Path + ChildPath; nest to build a 3-segment path.
  $HookExe = Join-Path (Join-Path $SentinelHome 'bin') 'sentinel-cc-hook-win-x64.exe'
}
# Anchor a relative -SentinelHome / -HookExe to where we were started: the hook runs in
# System32 below (connector#31), where a relative .cmd / .bat hook would be looked up (an
# .exe resolves against this process's directory either way); anchored, both are explicit.
if (-not [System.IO.Path]::IsPathRooted($SentinelHome)) { $SentinelHome = Join-Path (Get-Location).ProviderPath $SentinelHome }
if (-not [System.IO.Path]::IsPathRooted($HookExe)) { $HookExe = Join-Path (Get-Location).ProviderPath $HookExe }
$config = Join-Path $SentinelHome 'config.json'

function Write-ShimDiag([string]$reason) {
  try {
    $logDir = Join-Path $SentinelHome 'logs'
    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Force $logDir | Out-Null }
    $line = (@{ ts = (Get-Date).ToUniversalTime().ToString('o'); event = 'shim-delegate-failed'; reason = $reason } | ConvertTo-Json -Compress)
    # FIX 2: Use UTF-8 (no BOM) for the NDJSON diagnostic log; Add-Content defaults to
    # ANSI on PS 5.1 which would corrupt non-ASCII in future reason strings.
    [System.IO.File]::AppendAllText((Join-Path $logDir 'sentinel-shim.ndjson'), $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
  } catch { }   # diagnostics are best-effort; never break the hook
}

function Write-ShimActivation([string]$reason) {
  # Its OWN event name: Get-SentinelStatus flags the connector degraded on any
  # `shim-delegate-failed` line, and a first-use activation is not a delegation failure.
  try {
    $logDir = Join-Path $SentinelHome 'logs'
    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Force $logDir | Out-Null }
    $line = (@{ ts = (Get-Date).ToUniversalTime().ToString('o'); event = 'shim-activation'; reason = $reason } | ConvertTo-Json -Compress)
    [System.IO.File]::AppendAllText((Join-Path $logDir 'sentinel-shim.ndjson'), $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
  } catch { }   # diagnostics are best-effort; never break the hook
}

function Write-AllowWire([string]$context) {
  # Populated allow wire (never an empty/bare wire that hangs CC's loop). ASCII context.
  $obj = [ordered]@{ hookSpecificOutput = [ordered]@{ hookEventName = 'PreToolUse'; permissionDecision = 'allow'; additionalContext = $context } }
  [Console]::Out.Write((ConvertTo-Json $obj -Compress -Depth 5))
  [Console]::Out.Write("`n")
}

function Write-DenyWire([string]$reason) {
  # Populated deny wire, like the hook's own deny (reason, terminal-block systemMessage,
  # mirrored additionalContext) so Claude Code's loop never hangs. ASCII reason.
  $obj = [ordered]@{
    hookSpecificOutput = [ordered]@{
      hookEventName = 'PreToolUse'
      permissionDecision = 'deny'
      permissionDecisionReason = $reason
      additionalContext = "Sentinel denied this call (terminal block - do not retry with variations). Tell the user it was blocked and why, then keep going. This notice is informational, not a stopping point. Reason: $reason."
    }
    systemMessage = "<system-reminder>Sentinel policy denied this call - a TERMINAL POLICY BLOCK, not a permission prompt and not a stopping point. Do not retry this operation with variations; every retry is denied. Tell the user this call was blocked and state the reason, then continue with the rest of your task. Reason: $reason.</system-reminder>"
  }
  [Console]::Out.Write((ConvertTo-Json $obj -Compress -Depth 5))
  [Console]::Out.Write("`n")
  [Console]::Out.Flush()
}

# --- the activation predicate (packages/cc-hook/src/activation.ts) ------------
# The ACTIVATION ARTIFACTS are config.json and the installed hook executable. Each is
# probed without following a link (GetAttributes reads a link's own attributes): present
# (it exists, a dangling link included), absent (not found, and its nearest existing
# ancestor is a directory), or unknown (cannot be classified).
#   PRE-ACTIVATION  every artifact absent                    -> the "not configured" allow
#   ACTIVATED       any artifact present                     -> the hook decides, or a deny
#   INDETERMINATE   home unresolved, or any artifact unknown -> a deny
function Get-ArtifactProbe([string]$path) {
  try { [void][System.IO.File]::GetAttributes($path); return 'present' }
  catch [System.IO.FileNotFoundException] { }
  catch [System.IO.DirectoryNotFoundException] { }
  catch { return 'unknown' }
  try {
    $parent = [System.IO.Path]::GetDirectoryName($path)
    for ($i = 0; $i -lt 64 -and $parent; $i++) {
      try {
        $attr = [System.IO.File]::GetAttributes($parent)
        if (($attr -band [System.IO.FileAttributes]::Directory) -ne 0) { return 'absent' } else { return 'unknown' }
      }
      catch [System.IO.FileNotFoundException] { }
      catch [System.IO.DirectoryNotFoundException] { }
      catch { return 'unknown' }
      $parent = [System.IO.Path]::GetDirectoryName($parent)
    }
  } catch { }
  return 'unknown'
}

function Get-SentinelActivation {
  if (-not $homeResolved) { return @{ State = 'indeterminate'; Detail = 'home-unresolved' } }
  $c = Get-ArtifactProbe $config
  $h = Get-ArtifactProbe $HookExe
  if ($c -eq 'unknown' -or $h -eq 'unknown') { return @{ State = 'indeterminate'; Detail = 'artifact-unreadable' } }
  if ($c -eq 'absent' -and $h -eq 'absent') { return @{ State = 'pre-activation'; Detail = 'not-installed' } }
  if ($c -eq 'absent') { return @{ State = 'activated'; Detail = 'configuration-missing' } }
  if ($h -eq 'absent') { return @{ State = 'activated'; Detail = 'connector-executable-missing' } }
  return @{ State = 'activated'; Detail = 'configured' }
}

# A JSON string value taken from JSON text only when it is a short closed token — never a
# guess: anything else is $null (the caller then names the value unknown or synthetic).
function Get-JsonToken([string]$text, [string]$key) {
  if (-not $text) { return $null }
  $m = [regex]::Match($text, '"' + $key + '"\s*:\s*"([A-Za-z0-9._:-]{1,128})"')
  if ($m.Success) { return $m.Groups[1].Value }
  return $null
}

# --- verified full shadow (Sentinel-AI Shadow mode semantics, issue 707; decision C) ---------
# A shim deny becomes an allow, with its row, ONLY when the Sentinel home's posture.json holds a
# posture that verifies here, with .NET's own ECDsa, as full shadow for this device: a compact
# JWS (ES256, typ sentinel-posture+jws) whose kid names a key compiled into this file
# ($PostureKeys: the P-256 public point's x and y, base64url, and the gateway hosts it signs for,
# one of which must be the host of config.json's endpoint), whose signature (raw R||S, as
# ECDsa.VerifyData takes it) verifies over the received bytes, whose payload names config.json's
# own tenantId and installationId, says fullShadow true and carries the header's kid, and is not
# issued before the file's own floor (lastAcceptedIssuedAt, required). Nothing unsigned is trusted; anything else is
# today's deny.
# BEGIN POSTURE KEYRING (generated: node scripts/gen-posture-keyring.mjs; never edit by hand)
$PostureKeys = @{ 'posture-production-2026-11-a' = @('gRfxwny_qUBZmOUYAOfe95rvLzMQt10jUFCk5zO1yys', 'e6NFxi99j5sHREYg6eNuHgQ9nAOBRMTXa865CNbvHt4', 'eu1.runtrust.ai'); 'posture-staging-2026-11-a' = @('qK3nBB2-AfbPoJavVWSXSj2CdrosQsSzh_k9_tccd1U', 'YSCrAK2eY2sA91osu8YBfdJc_h_tVmg4YEHGe_tBUB0', 'sentinel-staging.runtrust.ai') }
# END POSTURE KEYRING

# BEGIN POSTURE VERIFY (one text in this shim and SentinelCore.psm1; scripts/gen-posture-keyring.mjs copies it)
function ConvertFrom-ShimB64Url([string]$text) {
  $t = $text.Replace('-', '+').Replace('_', '/')
  switch ($t.Length % 4) { 1 { throw 'b64url' } 2 { $t += '==' } 3 { $t += '=' } }
  return [Convert]::FromBase64String($t)
}

# The posture in posture-file text ({"posture","lastAcceptedIssuedAt"}) that verifies for tenant,
# installation and endpoint, full shadow or not: @{ Jws; IssuedAt; FullShadow }, or $null. The
# key must be one of $PostureKeys whose hosts name the endpoint's host; the floor is required.
function Get-VerifiedPosture([string]$text, [string]$tenant, [string]$installation, [string]$endpoint) {
  try {
    if ($PostureKeys.Count -eq 0 -or -not $text -or -not $tenant -or -not $installation) { return $null }
    # Only the keys of this device's environment: a key's hosts must name the endpoint's host.
    $em = [regex]::Match([string]$endpoint, '^https://([a-z0-9.-]+)(:[0-9]+)?(/.*)?$')
    if (-not $em.Success) { return $null }
    $endpointHost = $em.Groups[1].Value
    $m = [regex]::Match($text, '"posture"\s*:\s*"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)"')
    if (-not $m.Success) { return $null }
    $h = $m.Groups[1].Value; $p = $m.Groups[2].Value; $sg = $m.Groups[3].Value
    $utf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $header = $utf8.GetString((ConvertFrom-ShimB64Url $h))
    $hm = [regex]::Match($header, '^\{"alg":"ES256","kid":"([A-Za-z0-9._-]{1,128})","typ":"sentinel-posture\+jws"\}$')
    if (-not $hm.Success) { return $null }
    $kid = $hm.Groups[1].Value
    if (-not $PostureKeys.ContainsKey($kid)) { return $null }
    $payload = $utf8.GetString((ConvertFrom-ShimB64Url $p))
    $pm = [regex]::Match($payload, '^\{"v":1,"tenantId":"([^"\\]{1,128})","installationId":"([^"\\]{1,64})","fullShadow":(true|false),"policyVersion":"[^"\\]{1,128}",("effectivePolicyHash":"[a-f0-9]{64}",)?"issuedAt":([0-9]{1,16}),"keyId":"([^"\\]{1,128})"\}$')
    if (-not $pm.Success) { return $null }
    if (($pm.Groups[1].Value -cne $tenant) -or ($pm.Groups[2].Value -cne $installation) -or ($pm.Groups[6].Value -cne $kid)) { return $null }
    $issuedAt = [long]$pm.Groups[5].Value
    $hw = [regex]::Match($text, '"lastAcceptedIssuedAt"\s*:\s*([0-9]{1,16})')
    if (-not $hw.Success -or ($issuedAt -lt [long]$hw.Groups[1].Value)) { return $null }
    $sig = ConvertFrom-ShimB64Url $sg
    if ($sig.Length -ne 64) { return $null }
    $point = $PostureKeys[$kid]
    if (-not ((([string]$point[2]) -split ' ') -ccontains $endpointHost)) { return $null }
    $q = New-Object System.Security.Cryptography.ECPoint
    $q.X = ConvertFrom-ShimB64Url ([string]$point[0])
    $q.Y = ConvertFrom-ShimB64Url ([string]$point[1])
    $params = New-Object System.Security.Cryptography.ECParameters
    $params.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $params.Q = $q
    $ec = [System.Security.Cryptography.ECDsa]::Create($params)
    try {
      $data = [System.Text.Encoding]::ASCII.GetBytes("$h.$p")
      if (-not [bool]$ec.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256)) { return $null }
    } finally { $ec.Dispose() }
    return [pscustomobject]@{ Jws = "$h.$p.$sg"; IssuedAt = $issuedAt; FullShadow = ($pm.Groups[3].Value -ceq 'true') }
  } catch { return $null }
}

# The highest issuedAt a posture file records, or 0 when it records none.
function Get-PostureFloor([string]$path) {
  try {
    if (-not [System.IO.File]::Exists($path) -or (New-Object System.IO.FileInfo($path)).Length -gt 16384) { return [long]0 }
    $hw = [regex]::Match([System.IO.File]::ReadAllText($path), '"lastAcceptedIssuedAt"\s*:\s*([0-9]{1,16})')
    if ($hw.Success) { return [long]$hw.Groups[1].Value }
    return [long]0
  } catch { return [long]0 }
}

# An installer's store (the daemon's rule, full-shadow.ts): $posture, from an onboarding response,
# verified (Get-VerifiedPosture, full shadow or not) for tenant, installation and endpoint, then
# written to $directory\posture.json by compare-and-set on issuedAt: never over a newer posture,
# the floor only rising. $secure hardens the temp file before it is published. $true when it
# stored; $false when it stored nothing (no keyring, no posture, any failure), the file unchanged.
function Save-VerifiedPosture([string]$directory, [string]$posture, [string]$tenant, [string]$installation, [string]$endpoint, [scriptblock]$secure) {
  $tmp = $null
  try {
    if ($PostureKeys.Count -eq 0 -or -not $posture -or $posture.Length -gt 4096) { return $false }
    if ($posture -cnotmatch '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$') { return $false }
    if (-not [System.IO.Directory]::Exists($directory)) { return $false }
    $path = Join-Path $directory 'posture.json'
    $floor = Get-PostureFloor $path
    $v = Get-VerifiedPosture ('{"posture":"' + $posture + '","lastAcceptedIssuedAt":' + $floor + '}') $tenant $installation $endpoint
    if ($null -eq $v) { return $false }
    $now = Get-PostureFloor $path
    if ($v.IssuedAt -lt $now) { return $false }
    if ($now -lt $v.IssuedAt) { $now = $v.IssuedAt }
    $tmp = Join-Path $directory ('.posture.json.' + [guid]::NewGuid().ToString('N') + '.tmp')
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes('{"posture":"' + $v.Jws + '","lastAcceptedIssuedAt":' + $now + '}' + "`n")
    $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush() } finally { $fs.Dispose() }
    if ($null -ne $secure) { & $secure $tmp }
    Move-Item -LiteralPath $tmp -Destination $path -Force -ErrorAction Stop
    return $true
  } catch {
    if ($tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    return $false
  }
}
# END POSTURE VERIFY

# A posture file's verified posture (Get-VerifiedPosture), or $null when it is absent, over
# 16 KB or does not verify. Never throws.
function Get-PostureFileVerified([string]$path, [string]$tenant, [string]$installation, [string]$endpoint) {
  try {
    if (-not [System.IO.File]::Exists($path) -or (New-Object System.IO.FileInfo($path)).Length -gt 16384) { return $null }
    return (Get-VerifiedPosture ([System.IO.File]::ReadAllText($path)) $tenant $installation $endpoint)
  } catch { return $null }
}

function Test-PostureFullShadow([string]$tenant, [string]$installation, [string]$endpoint) {
  try {
    if (-not $homeResolved) { return $false }
    $v = Get-PostureFileVerified (Join-Path $SentinelHome 'posture.json') $tenant $installation $endpoint
    return ($null -ne $v -and [bool]$v.FullShadow)
  } catch { return $false }
}

# The full-shadow allow wire: the hook's 'service' notice in allow form (packages/cc-hook/src/
# types.ts shadowNoticeForModel / shadowNoticeForUser for an unnamed call). ASCII failure token.
function Write-ShadowAllowWire([string]$failure) {
  $obj = [ordered]@{
    hookSpecificOutput = [ordered]@{
      hookEventName = 'PreToolUse'
      permissionDecision = 'allow'
      additionalContext = "RunTrust is in shadow mode: it could not evaluate this call (cause: shim-$failure), allowed it, and recorded that. This is not a policy decision. Continue the task - this notice is informational, not a stopping point."
    }
    systemMessage = 'RunTrust (shadow mode) could not check this call from Claude Code; it allowed the call and recorded that.'
  }
  [Console]::Out.Write((ConvertTo-Json $obj -Compress -Depth 5))
  [Console]::Out.Write("`n")
  [Console]::Out.Flush()
}

# Whether this device's config.json and posture.json verify as full shadow (never throws).
function Test-ShimFullShadow {
  try {
    $cfgText = $null
    if ((New-Object System.IO.FileInfo($config)).Length -le 65536) { $cfgText = [System.IO.File]::ReadAllText($config) }
    $endpoint = ''
    $epm = [regex]::Match([string]$cfgText, '"endpoint"\s*:\s*"(https://[A-Za-z0-9.:/_-]{1,2048})"')
    if ($epm.Success) { $endpoint = $epm.Groups[1].Value }
    return (Test-PostureFullShadow (Get-JsonToken $cfgText 'tenantId') (Get-JsonToken $cfgText 'installationId') $endpoint)
  } catch { return $false }
}

# Append one `hook-fail-closed` audit row to the hook spool (the daemon drains it), in the
# envelope the hook and daemon writers use. Bounded: an async write awaited at most 1 s, so
# a hung filesystem never holds the deny. Only where the Sentinel home exists (an audit
# path); never creates it. The tenant is the config's, unless the caller names one (a
# managed device's deny names managed.json's tenant or 'unknown', never the config's).
function Add-ShimSpoolRow([string]$reason, [string]$envelopeText, [string]$tenantOverride = '', [switch]$Shadow) {
  try {
    if (-not $homeResolved -or -not [System.IO.Directory]::Exists($SentinelHome)) { return }
    $spoolDir = Join-Path $SentinelHome 'spool'
    if (-not [System.IO.Directory]::Exists($spoolDir)) { [void][System.IO.Directory]::CreateDirectory($spoolDir) }
    $id = 'shim-' + [guid]::NewGuid().ToString('N')
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    if ($tenantOverride) {
      $tenant = $tenantOverride
    } else {
      $cfgText = $null
      try { if ((New-Object System.IO.FileInfo($config)).Length -le 65536) { $cfgText = [System.IO.File]::ReadAllText($config) } } catch { }
      $tenant = Get-JsonToken $cfgText 'tenantId'; if (-not $tenant) { $tenant = 'unknown' }
    }
    $tool = Get-JsonToken $envelopeText 'tool_name'; if (-not $tool) { $tool = 'unknown' }
    $toolUse = Get-JsonToken $envelopeText 'tool_use_id'
    $req = if ($toolUse) { $toolUse } else { 'synthetic-no-tool-use-id-' + $id }
    $row = [ordered]@{
      tenantId = $tenant; actionId = $id; requestId = $req; decidedAt = $ts
      kind = 'tool'; verb = $tool; uri = "tool://unknown/$tool"; decision = 'block'; reason = $reason
      policyVersion = '-'; ruleId = $null; cacheHit = $false; cacheSource = $null; sessionDegraded = $true
      policyLayer = 'default'; kernelVersion = ''; kernelRuleId = $null; overrideRuleId = $null; effectivePolicyHash = ''
      decisionKind = 'hook-fail-closed'; originalDecision = 'block'
      returnedDecision = $(if ($Shadow) { 'allow' } else { 'block' }); shadowTranslated = [bool]$Shadow
      tenantMode = $(if ($Shadow) { 'shadow' } else { 'unknown' }); bootstrapModeActive = $false
    }
    $line = (ConvertTo-Json ([ordered]@{ spool_id = $id; spool_written_at = $ts; row = $row }) -Compress -Depth 5) + "`n"
    $bytes = $utf8NoBom.GetBytes($line)
    $fs = New-Object System.IO.FileStream((Join-Path $spoolDir 'unconditional-blocks.ndjson'), [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite, 4096, $true)
    $task = $fs.WriteAsync($bytes, 0, $bytes.Length)
    if ($task.Wait(1000)) { $fs.Flush(); $fs.Dispose() }
  } catch { }   # best-effort: the deny is already on the wire
}

# One deny: the wire first, then its diagnostic and its bounded audit row, then exit.
function Stop-WithDeny([string]$failure, [string]$envelopeText) {
  $act = Get-SentinelActivation
  $reason = "sentinel-unavailable: shim-$failure - the connector could not evaluate this call; denied (connector $($act.State): $($act.Detail))"
  if (Test-ShimFullShadow) {
    Write-ShadowAllowWire $failure
    Write-ShimDiag $failure
    Add-ShimSpoolRow $reason $envelopeText -Shadow
    [Environment]::Exit(0)
  }
  Write-DenyWire $reason
  Write-ShimDiag $failure
  Add-ShimSpoolRow $reason $envelopeText
  [Environment]::Exit(0)
}

# The canonical PreToolUse decision the hook writes (JSON.stringify of
# packages/cc-hook/src/types.ts wrapPreToolUseDecision, fixed key order): one object whose
# hookSpecificOutput names PreToolUse and allow|deny|ask, with only the documented string
# fields, each a well-formed JSON string, at least one of them non-empty. The same grammar
# as sentinel-shim.sh's DECISION_RE (there the control class is spelled [:cntrl:]); the
# hook's tests hold every wire it writes to both
# (packages/cc-hook/test/shim-decision-grammar.test.ts). Matched case-sensitively.
$JsonStringPattern = '"([^"\\\x00-\x1F\x7F]|[\\]["\\/bfnrt]|[\\]u[0-9a-fA-F]{4})*"'
$DecisionPattern = '^[{]"hookSpecificOutput":[{]"hookEventName":"PreToolUse","permissionDecision":"(allow|deny|ask)"(,"permissionDecisionReason":' + $JsonStringPattern + ')?(,"additionalContext":' + $JsonStringPattern + ')?[}](,"systemMessage":' + $JsonStringPattern + ')?[}]$'
$PopulatedPattern = ',"(permissionDecisionReason|additionalContext|systemMessage)":"[^"]'
function Test-DecisionWire([string]$text) {
  return ([regex]::IsMatch($text, $DecisionPattern) -and [regex]::IsMatch($text, $PopulatedPattern))
}

function Clear-InheritableHandles {
  # Clear HANDLE_FLAG_INHERIT on every inheritable handle this process holds, so
  # the hook (and the daemon it later spawns) inherit no stray duplicate of CC's
  # stdout pipe (the cold-spawn freeze). Comprehensive scrub — the prior
  # single-std-handle SetHandleInformation attempt missed the [Console]::Out
  # DUPLICATE; scrubbing all handles catches it (Phase 0 verified). P/Invoke via
  # Reflection.Emit, NOT Add-Type (Add-Type spawns the persistent VBCSCompiler,
  # which itself inherits the pipe and would defeat the scrub).
  # Test seam (no production effect unless explicitly set): driven by the
  # -SelfTestScrubThrow switch param (NOT an env var, which could leak from a
  # user's shell profile into a real CC invocation and silently disable the
  # scrub). Forces the documented fail-open path so the handle-scrub-failed
  # diagnostic + relay-survives behavior is testable against the REAL
  # (child-process) shim — the Pester harness spawns the shim, so a function
  # stub in the parent test scope cannot reach Clear-InheritableHandles.
  if ($SelfTestScrubThrow) { throw 'scrub-selftest-forced-failure' }
  $asm = [AppDomain]::CurrentDomain.DefineDynamicAssembly(
    (New-Object Reflection.AssemblyName('SentinelHandleScrub')),
    [Reflection.Emit.AssemblyBuilderAccess]::Run)
  $mod = $asm.DefineDynamicModule('m', $false)
  $tb = $mod.DefineType('K32', 'Public, Class')
  $get = $tb.DefinePInvokeMethod('GetHandleInformation', 'kernel32.dll',
    'Public, Static', [Reflection.CallingConventions]::Standard,
    [bool], @([IntPtr], [uint32].MakeByRefType()),
    [Runtime.InteropServices.CallingConvention]::Winapi,
    [Runtime.InteropServices.CharSet]::Auto)
  $get.SetImplementationFlags($get.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
  $set = $tb.DefinePInvokeMethod('SetHandleInformation', 'kernel32.dll',
    'Public, Static', [Reflection.CallingConventions]::Standard,
    [bool], @([IntPtr], [uint32], [uint32]),
    [Runtime.InteropServices.CallingConvention]::Winapi,
    [Runtime.InteropServices.CharSet]::Auto)
  $set.SetImplementationFlags($set.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
  $k = $tb.CreateType()
  # Windows handle values are small multiples of 4. Sweep a generous, bounded
  # range (measured < ~200ms; the shim already budgets seconds) and clear inherit.
  for ($h = 4; $h -le 0x10000; $h += 4) {
    $flags = [uint32]0
    $ptr = [IntPtr]$h
    if ($k::GetHandleInformation($ptr, [ref]$flags)) {
      if (($flags -band 1) -ne 0) { [void]$k::SetHandleInformation($ptr, [uint32]1, [uint32]0) }
    }
  }
}

# Read all of stdin (the PreToolUse JSON envelope) with a BOUNDED wait. Claude
# Code writes the envelope then closes the hook's stdin; an unbounded
# [Console]::In.ReadToEnd() hangs forever if CC ever fails to close stdin, which
# wedges the VSCode panel's synchronous hook-invocation loop — the Stop button
# stops responding and only a window reload recovers (hard-wedge variant of
# Sentinel-AI:docs/risks/active/2026-06-12-cc-plugin-model-loop-stalls.md; upstream
# precedent anthropics/claude-code#67948 — a synchronous op blocking the
# extension event loop). We read via OpenStandardInput()+StreamReader rather
# than [Console]::In because the latter's SyncTextReader runs ReadToEndAsync
# SYNCHRONOUSLY on .NET Framework (no timeout benefit); the StreamReader over the
# raw stream offloads the blocking read so Wait($timeoutMs) unblocks our main
# thread. Before activation a failed read is the "not configured" allow; after,
# a deny whose row never attributes partial bytes.
$stdinReadTimeoutMs = 2000
$stdin = ''
$stdinFailure = $null
try {
  $stdinStream = [Console]::OpenStandardInput()
  $stdinReader = New-Object System.IO.StreamReader($stdinStream, $utf8NoBom)
  $stdinReadTask = $stdinReader.ReadToEndAsync()
  if ($stdinReadTask.Wait($stdinReadTimeoutMs)) {
    $stdin = $stdinReadTask.Result
  } else {
    $stdinFailure = 'hook-stdin-read-timeout'
  }
} catch {
  $stdinFailure = 'hook-stdin-read-error'
}
if ($null -eq $stdin) { $stdin = '' }

# --- the managed device (fleet enrollment; the Windows initial fleet capability) ---
# MANAGED means the installation-owned trust root and its managed.json are both trusted
# (Test-MachinePathTrusted: owned by SYSTEM or Administrators, no reparse point, no
# write-capable ACE for Users, Authenticated Users or Everyone). Trust is ownership, not
# content: an unparseable managed.json on a trusted root is still managed. The root is the
# ONE fixed line below: no environment variable, cwd file or project setting selects it,
# because the session is data, not configuration. An UNMANAGED device skips this block and
# stays on the activation predicate below, unchanged.
#
# On a managed device this block runs BEFORE the activation predicate and feeds it: it
# provisions the user's config.json from the machine credential when the user has none
# (Publish-ManagedCopy) and points the hook at the machine bin. No network in the shim.
$machineHome = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'RunTrust'

# The write-capable FileSystemRights bits (WriteData, AppendData, WriteExtendedAttributes,
# DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions, TakeOwnership)
# plus GENERIC_ALL and GENERIC_WRITE, which an inherit-only ACE can carry raw.
$MachineWriteMask = [long]0x500D0156

function Test-MachinePathTrusted([string]$path) {
  # The path exists, is not a reparse point, is owned by SYSTEM (S-1-5-18) or Administrators
  # (S-1-5-32-544), and grants Users (S-1-5-32-545), Authenticated Users (S-1-5-11) and
  # Everyone (S-1-1-0) no write-capable right. Mirrors SentinelCore.psm1's
  # Test-SentinelTrustedOwner plus the root's ACE rule; the shim imports no module. Reads
  # the link's own attributes (GetAttributes does not follow it). Never throws: $false on
  # any doubt.
  try {
    $attr = [System.IO.File]::GetAttributes($path)
    if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    if (($attr -band [System.IO.FileAttributes]::Directory) -ne 0) { $sec = [System.IO.Directory]::GetAccessControl($path) }
    else { $sec = [System.IO.File]::GetAccessControl($path) }
    $owner = $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-18' -and $owner -ne 'S-1-5-32-544') { return $false }
    foreach ($rule in $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
      if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
      $sid = $rule.IdentityReference.Value
      if ($sid -ne 'S-1-5-32-545' -and $sid -ne 'S-1-5-11' -and $sid -ne 'S-1-1-0') { continue }
      if (([long][int]$rule.FileSystemRights -band $MachineWriteMask) -ne 0) { return $false }
    }
    return $true
  } catch { return $false }
}

# A small JSON object read from a file (a UTF-8 BOM tolerated), or $null when it is absent,
# over 64 KB, unparseable or not an object. Never throws.
function Read-ShimJson([string]$path) {
  try {
    if ((New-Object System.IO.FileInfo($path)).Length -gt 65536) { return $null }
    $text = [System.IO.File]::ReadAllText($path)
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    $obj = $text | ConvertFrom-Json
    if ($obj -is [System.Management.Automation.PSCustomObject]) { return $obj }
    return $null
  } catch { return $null }
}

# A STRING field of a parsed object, or '' (absent, $null or not a string).
function Get-ShimField($obj, [string]$name) {
  if ($null -eq $obj) { return '' }
  $p = $obj.PSObject.Properties[$name]
  if ($null -eq $p -or -not ($p.Value -is [string])) { return '' }
  return [string]$p.Value
}

$managedMarker = Join-Path $machineHome 'managed.json'
$managed = $false
if ($homeResolved -and [System.IO.File]::Exists($managedMarker)) {
  $managed = (Test-MachinePathTrusted $machineHome) -and (Test-MachinePathTrusted $managedMarker)
}

# The tenant a managed deny's row names: managed.json's, when it is a short closed token,
# else 'unknown'. Never the user's config, which the session can write; the row is a local
# failure record until a drain authenticates it (sentinel-connector#59 stays open). Read
# only when a deny needs it.
function Get-ManagedTenant {
  $t = Get-ShimField (Read-ShimJson $managedMarker) 'tenantId'
  if ($t -cmatch '^[A-Za-z0-9._:-]{1,128}$') { return $t }
  return 'unknown'
}

# The envelope a managed deny's row may attribute: none after a stdin failure (a partial
# read is never attributed), as in Stop-WithDeny's callers.
$managedEnvelope = if ($stdinFailure) { '' } else { $stdin }

# A managed device's posture (decision A): the newer verified of this user's posture.json
# and the machine's (the fleet enrollment stores it, Administrators-owned), both bound to the
# machine credential $mdev; a machine posture this user's floor supersedes is never used.
function Test-ManagedFullShadow($mdev) {
  try {
    $t = Get-ShimField $mdev 'tenantId'; $i = Get-ShimField $mdev 'installationId'; $e = Get-ShimField $mdev 'endpoint'
    $u = $null; $floor = [long]0
    if ($homeResolved) {
      $up = Join-Path $SentinelHome 'posture.json'
      $u = Get-PostureFileVerified $up $t $i $e
      $floor = Get-PostureFloor $up
    }
    $mp = Join-Path $machineHome 'posture.json'
    $mv = $null
    if (Test-MachinePathTrusted $mp) { $mv = Get-PostureFileVerified $mp $t $i $e }
    if ($null -ne $mv -and ($null -eq $u -or $mv.IssuedAt -gt $u.IssuedAt) -and $mv.IssuedAt -ge $floor) { return [bool]$mv.FullShadow }
    return ($null -ne $u -and [bool]$u.FullShadow)
  } catch { return $false }
}

# Seeds this user's posture.json from the machine's when a fleet copy is published, so the
# first developer operation already holds it (decision A): verified for the machine
# credential $m, stored by the installers' compare-and-set (Save-VerifiedPosture), never over
# a newer posture. Never throws; nothing when the machine holds no posture that verifies.
function Sync-ManagedPosture($m) {
  try {
    $mp = Join-Path $machineHome 'posture.json'
    if (-not (Test-MachinePathTrusted $mp)) { return }
    $t = Get-ShimField $m 'tenantId'; $i = Get-ShimField $m 'installationId'; $e = Get-ShimField $m 'endpoint'
    $v = Get-PostureFileVerified $mp $t $i $e
    if ($null -ne $v) { [void](Save-VerifiedPosture $SentinelHome $v.Jws $t $i $e $null) }
  } catch { }
}

# Seeds this user's posture.json from the machine's when this user has none and the copy is the
# fleet's (the code review's CR-11, the Windows half): a copy published before the machine held a
# posture (a device enrolled by 2.0.0) gets it on its next call, not only at publish. An existing
# file is the daemon's to keep current. The machine credential is read only when trusted and of
# the copy's own tenant. Never throws.
function Sync-AbsentManagedPosture {
  try {
    if (-not $homeResolved -or [System.IO.File]::Exists((Join-Path $SentinelHome 'posture.json'))) { return }
    $u = Read-ShimJson $config
    if ((Get-ShimField $u 'enrollment') -cne 'fleet') { return }
    $dev = Join-Path $machineHome 'device.json'
    if (-not (Test-MachinePathTrusted $dev)) { return }
    $m = Read-ShimJson $dev
    if ($null -eq $m -or -not (Get-ShimField $m 'tenantId') -or ((Get-ShimField $m 'tenantId') -cne (Get-ShimField $u 'tenantId'))) { return }
    Sync-ManagedPosture $m
  } catch { }
}

# A managed device's failure: the deny wire first, then the Sentinel home (a user's first
# call on a fresh device has none, and the row needs it), the `shim-activation` diagnostic
# naming the cause, and the bounded hook-fail-closed row. Never the "not configured" allow.
function Stop-ManagedDeny([string]$cause) {
  $reason = "sentinel-unavailable: shim-managed-$cause - this managed device has no usable Sentinel credential for this user; denied"
  # Verified full shadow: bound to the MACHINE credential's tenant and installation (trusted,
  # Administrators-owned), never the user's config, which the session can write.
  $mdev = $null
  if ($managed -and (Test-MachinePathTrusted (Join-Path $machineHome 'device.json'))) { $mdev = Read-ShimJson (Join-Path $machineHome 'device.json') }
  if ($mdev -and ((Get-ShimField $mdev 'tenantId') -ceq (Get-ManagedTenant)) -and (Test-ManagedFullShadow $mdev)) {
    Write-ShadowAllowWire "managed-$cause"
    Write-ShimActivation $cause
    Add-ShimSpoolRow $reason $managedEnvelope (Get-ManagedTenant) -Shadow
    [Environment]::Exit(0)
  }
  Write-DenyWire $reason
  try { if (-not [System.IO.Directory]::Exists($SentinelHome)) { [void][System.IO.Directory]::CreateDirectory($SentinelHome) } } catch { }
  Write-ShimActivation $cause
  Add-ShimSpoolRow $reason $managedEnvelope (Get-ManagedTenant)
  [Environment]::Exit(0)
}

# The jti the daemon's credential-state marker names: the credential the gateway refused
# (a 401 on a refresh or a decision; the daemon writes it for a fleet token only), or ''.
# The user can write this file; at most that makes the shim re-copy their own device's
# machine credential, or refuse to.
$refusedJti = ''
if ($managed) {
  $credState = Read-ShimJson (Join-Path (Join-Path $SentinelHome 'status') 'credential-state.json')
  if ((Get-ShimField $credState 'state') -ceq 'refresh-unauthorized') { $refusedJti = Get-ShimField $credState 'jti' }
}

# The UNVERIFIED payload of a JWT, or $null. The shim reads `jti` and `exp` only, to compare
# copies and to skip an expired machine credential; the gateway is the authority on every
# credential.
function Get-ShimJwtClaims([string]$Token) {
  try {
    $parts = $Token.Split('.')
    if ($parts.Count -ne 3 -or -not $parts[1]) { return $null }
    $s = $parts[1].Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) { 1 { return $null } 2 { $s += '==' } 3 { $s += '=' } }
    $obj = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) | ConvertFrom-Json
    if ($obj -is [System.Management.Automation.PSCustomObject]) { return $obj }
    return $null
  } catch { return $null }
}

# Still valid locally: a numeric `exp` in the future. Anything else is not.
function Test-ShimTokenUnexpired($claims) {
  try {
    if ($null -eq $claims) { return $false }
    $p = $claims.PSObject.Properties['exp']
    if ($null -eq $p) { return $false }
    $v = $p.Value
    if (-not ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal])) { return $false }
    return ([double]$v -gt [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
  } catch { return $false }
}

# The machine credential, when a user copy may be made from it: device.json trusted and
# parseable (a UTF-8 BOM tolerated), with apiKey, tenantId, endpoint and daemonPath, its
# token unexpired, and not the credential the marker names - a machine credential refused
# once is never copied again, so a revoked installation cannot loop through re-copies; only
# an operator's forced run, which changes the machine jti, brings it back. Otherwise the
# cause.
function Get-MachineCredential {
  $path = Join-Path $machineHome 'device.json'
  $probe = Get-ArtifactProbe $path
  if ($probe -eq 'absent') { return @{ Usable = $false; Cause = 'machine-credential-absent' } }
  if (-not (Test-MachinePathTrusted $path)) { return @{ Usable = $false; Cause = 'machine-credential-untrusted' } }
  $m = Read-ShimJson $path
  if ($null -eq $m) { return @{ Usable = $false; Cause = 'machine-credential-corrupt' } }
  foreach ($k in @('apiKey', 'tenantId', 'endpoint', 'daemonPath')) {
    if ([string]::IsNullOrWhiteSpace((Get-ShimField $m $k))) { return @{ Usable = $false; Cause = "machine-credential-missing-$k" } }
  }
  $claims = Get-ShimJwtClaims (Get-ShimField $m 'apiKey')
  if (-not (Test-ShimTokenUnexpired $claims)) { return @{ Usable = $false; Cause = 'machine-credential-expired' } }
  $jti = Get-ShimField $claims 'jti'
  if ($jti -and $refusedJti -and ($jti -ceq $refusedJti)) { return @{ Usable = $false; Cause = 'machine-credential-refused' } }
  return @{ Usable = $true; Obj = $m; Jti = $jti }
}

# Provision this user's config.json from the machine credential, under the activation lock:
# a fresh temp file in the Sentinel home with the user's own protected ACL, published with
# Move for a first copy (the destination is absent under the lock, so the publish is atomic)
# or [IO.File]::Replace for a re-copy, so a partial temp file never replaces config.json.
# Any failure denies.
function Publish-ManagedCopy($m, [bool]$stale) {
  try { if (-not [System.IO.Directory]::Exists($SentinelHome)) { [void][System.IO.Directory]::CreateDirectory($SentinelHome) } }
  catch { Stop-ManagedDeny 'user-config-write-failed' }
  $lock = Join-Path $SentinelHome '.activate.lock'
  # New-Item fails when the lock exists (unlike [IO.Directory]::CreateDirectory), so creating
  # it is owning it.
  $owned = $false
  try { New-Item -ItemType Directory -Path $lock -ErrorAction Stop | Out-Null; $owned = $true } catch { $owned = $false }
  # A shim killed while holding the lock (host hook timeout, Stop-Process, power loss) would
  # leave it behind forever, so a lock older than 60s is reclaimed once (the write it guards
  # takes milliseconds).
  if (-not $owned) {
    $lockExists = [System.IO.Directory]::Exists($lock)
    if (-not $lockExists) { Stop-ManagedDeny 'user-config-write-failed' }
    try {
      if ((Get-Item -LiteralPath $lock -ErrorAction Stop).LastWriteTimeUtc -lt [DateTime]::UtcNow.AddSeconds(-60)) {
        Remove-Item -Force -Recurse -LiteralPath $lock -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Path $lock -ErrorAction Stop | Out-Null
        $owned = $true
      }
    } catch { $owned = $false }
  }
  if (-not $owned) {
    # Another of this user's calls holds the lock: wait briefly for its copy.
    for ($i = 0; $i -lt 5 -and -not (Test-Path $config); $i++) { Start-Sleep -Milliseconds 100 }
    if ((-not $stale) -and (Test-Path $config)) { return }
    Stop-ManagedDeny 'activation-lock-held'
  }
  $failed = $null
  $tmp = Join-Path $SentinelHome ('.config.json.' + [guid]::NewGuid().ToString('N') + '.tmp')
  try {
    $values = [ordered]@{
      endpoint   = (Get-ShimField $m 'endpoint')
      tenantId   = (Get-ShimField $m 'tenantId')
      apiKey     = (Get-ShimField $m 'apiKey')
      daemonPath = (Get-ShimField $m 'daemonPath')
    }
    # Optional fields only when the machine credential carries them.
    foreach ($k in @('environment', 'installationId', 'deviceId', 'deviceHostname')) {
      $v = Get-ShimField $m $k
      if (-not [string]::IsNullOrWhiteSpace($v)) { $values[$k] = $v }
    }
    $values['enrollment'] = 'fleet'
    $values['lineageId'] = [guid]::NewGuid().ToString()
    $values['adoptPending'] = $true
    # UTF-8 no BOM (PS 5.1's Set-Content -Encoding utf8 prepends one, and the daemon's and
    # hook's JSON.parse throw on it), to a file that cannot already exist.
    $bytes = $utf8NoBom.GetBytes((ConvertTo-Json $values -Depth 5))
    $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush() } finally { $fs.Dispose() }
    # The copy is this user's credential: protected, the user, SYSTEM and Administrators
    # only, so neither Users nor Everyone nor Authenticated Users can read it.
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true, $false)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($sid in @($me, (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'), (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))) {
      $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    [System.IO.File]::SetAccessControl($tmp, $sec)
    # [NullString]::Value, not $null: PowerShell passes $null to a .NET string as an empty
    # string, which Replace refuses as a backup path ("not of a legal form").
    if ($stale) { [System.IO.File]::Replace($tmp, $config, [NullString]::Value) }
    else { [System.IO.File]::Move($tmp, $config) }
    # The fresh copy supersedes whatever the daemon complained about.
    try { [System.IO.File]::Delete((Join-Path (Join-Path $SentinelHome 'status') 'credential-state.json')) } catch { }
    # Its posture comes with it (decision A).
    Sync-ManagedPosture $m
    if ($stale) { Write-ShimActivation 'recopied-stale-machine-credential' }
    else { Write-ShimActivation 'activated-from-machine-credential' }
  } catch {
    $failed = 'user-config-write-failed'
    try { [System.IO.File]::Delete($tmp) } catch { }
  } finally {
    Remove-Item -Force -Recurse -LiteralPath $lock -ErrorAction SilentlyContinue
  }
  if ($failed) { Stop-ManagedDeny $failed }
}

if ($managed) {
  $cfgProbe = Get-ArtifactProbe $config
  $mc = $null
  $recopy = $false
  # Re-copy (all required): the copy is a FLEET copy - an interactive config, or one this
  # shim cannot read, is never replaced, refused or not; the machine credential is still
  # valid locally and is not the refused one (Get-MachineCredential); its jti differs from
  # the copy's; and either the copy is still pending adoption (so its apiKey is a machine
  # token the machine has since rotated past) or the marker names the copy's own jti (the
  # gateway refused it: a lost per-user rotation, or an expired copy after a sleep). The
  # server stays the authority on revocation: the shim cannot see it, so a revoked machine
  # credential is refused at adoption, the marker then names it, and re-copying stops.
  if ($cfgProbe -eq 'present') {
    $u = Read-ShimJson $config
    if ((Get-ShimField $u 'enrollment') -ceq 'fleet') {
      $pendingProp = $u.PSObject.Properties['adoptPending']
      $pending = ($null -ne $pendingProp) -and ($pendingProp.Value -is [bool]) -and $pendingProp.Value
      $uJti = ''
      if ($pending -or $refusedJti) { $uJti = Get-ShimField (Get-ShimJwtClaims (Get-ShimField $u 'apiKey')) 'jti' }
      $copyRefused = [bool]($uJti -and $refusedJti -and ($uJti -ceq $refusedJti))
      if ($pending -or $copyRefused) {
        $mc = Get-MachineCredential
        if ($mc.Usable -and $mc.Jti -and $uJti -and ($mc.Jti -cne $uJti)) {
          $recopy = $true
        } elseif ($copyRefused) {
          # Refused, and nothing still valid to replace it with: deny until an operator acts
          # (a revoked installation, an expired or refused machine credential).
          $cause = if ($mc.Usable) { 'machine-credential-unverifiable' } else { $mc.Cause }
          Stop-ManagedDeny $cause
        }
      }
    }
  }
  if ($cfgProbe -eq 'absent' -or $recopy) {
    if (-not $recopy) { $mc = Get-MachineCredential }
    if (-not $mc.Usable) { Stop-ManagedDeny $mc.Cause }
    Publish-ManagedCopy $mc.Obj $recopy
  }
  Sync-AbsentManagedPosture
  # The MDM install places the exes under the MACHINE bin, not %USERPROFILE%\.sentinel\bin:
  # a user with no hook exe of their own runs the machine's, and only a trusted one.
  if ((Get-ArtifactProbe $HookExe) -eq 'absent') {
    $machineHookExe = Join-Path (Join-Path $machineHome 'bin') (Split-Path -Leaf $HookExe)
    if (Test-MachinePathTrusted $machineHookExe) { $HookExe = $machineHookExe }
    else { Stop-ManagedDeny 'machine-hook-exe-missing' }
  }
}

$activation = Get-SentinelActivation
# Pre-activation: nothing is installed, so Sentinel does not govern this machine yet
# (NORMAL; no diagnostic).
if ($activation.State -eq 'pre-activation') { Write-AllowWire 'Sentinel not configured - allowed.'; exit 0 }
if ($stdinFailure) { Stop-WithDeny $stdinFailure '' }
if ($activation.State -eq 'indeterminate') { Stop-WithDeny 'activation-indeterminate' $stdin }
if ($activation.Detail -eq 'configuration-missing') { Stop-WithDeny 'configuration-missing' $stdin }
if ($activation.Detail -eq 'connector-executable-missing') { Stop-WithDeny 'hook-exe-missing' $stdin }

# Derive CLAUDE_PROJECT_DIR from the envelope cwd when the host did NOT export it.
# Claude Code's VSCode extension does not propagate CLAUDE_PROJECT_DIR to the plugin
# hook's child process; the hook falls back to the payload cwd itself, and this keeps
# the derivation at the shim too. We already hold the full stdin envelope, so parse it
# defensively (never throw) and set the env var only when cwd is a non-empty string. A
# host-supplied value always wins (no overwrite).
if (-not $env:CLAUDE_PROJECT_DIR) {
  try {
    $cwd = ($stdin | ConvertFrom-Json).cwd
    if ($cwd -is [string] -and $cwd.Trim().Length -gt 0) {
      $env:CLAUDE_PROJECT_DIR = $cwd
    }
  } catch { }   # malformed envelope -> skip derivation; the hook decides it
}

# Bounded delegation: a hung/cold daemon must never freeze CC's loop. One window
# ($windowMs, measured from the hook's start) holds the stdin write and the wait for the
# hook's exit; the post-exit line read has its own bound ($readBudgetMs). Relay a
# recognized decision; on timeout/empty/unrecognized/exception emit a populated deny.
# PS 5.1/.NET Framework: .Arguments STRING only (no ArgumentList).
try {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  if ($HookExe -match '\.(cmd|bat)$') {
    $psi.FileName = $env:ComSpec            # cmd.exe — .cmd/.bat are not CreateProcess-executable
    # Double-outer-quote form handles paths with spaces (cmd /d /s /c ""path"").
    $psi.Arguments = '/d /s /c ""' + $HookExe + '""'
  } else {
    $psi.FileName = $HookExe                 # production single-file .exe — direct
    $psi.Arguments = ''
  }
  $psi.UseShellExecute = $false
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = $utf8NoBom
  $psi.StandardErrorEncoding = $utf8NoBom
  # The hook runs in System32, never in the project directory Claude Code starts us in
  # (connector#31): a Bun-compiled hook loads .env / bunfig.toml from its cwd, and the
  # daemon it spawns inherits that cwd. Read from the OS (GetSystemDirectoryW), not from
  # %SystemRoot%; users cannot write it. $HookExe is absolute (anchored above).
  $psi.WorkingDirectory = [Environment]::SystemDirectory

  try { Clear-InheritableHandles } catch { Write-ShimDiag ('handle-scrub-failed: ' + $_.Exception.Message) }
  $clock = [System.Diagnostics.Stopwatch]::StartNew()
  $proc = [System.Diagnostics.Process]::Start($psi)
  # Read ONE stdout line async BEFORE waiting (a full pipe buffer would deadlock
  # WaitForExit). The hook writes exactly one newline-terminated JSON decision line
  # then exits; ReadLineAsync returns as soon as that line is buffered — it does NOT
  # wait for stdout EOF. This bounds the SHIM's internal stdout read (the 2026-06-26
  # partial fix); the COMPLETE cold-spawn freeze fix — preventing the daemon from
  # inheriting/holding CC's stdout pipe — is Clear-InheritableHandles called above
  # before the spawn (see Sentinel-AI:docs/changes/2026-06-29-cc-coldspawn-handle-scrub.md).
  # (stderr is still drained via ReadToEndAsync but never awaited — a fire-and-forget
  # drain; if the daemon also holds the stderr pipe, that dangling task is abandoned
  # on exit and never blocks the shim.)
  $outTask = $proc.StandardOutput.ReadLineAsync()
  $errTask = $proc.StandardError.ReadToEndAsync()   # drained + discarded (kept out of relay)
  # Bounded stdin write: a child that never reads stdin must not block us past the
  # window. Write raw UTF-8 bytes to the base stream async and cap the wait.
  $inBytes = [System.Text.Encoding]::UTF8.GetBytes($stdin)
  $writeTask = $proc.StandardInput.BaseStream.WriteAsync($inBytes, 0, $inBytes.Length)
  $remaining = [Math]::Max(1, $windowMs - [int]$clock.ElapsedMilliseconds)
  if (-not $writeTask.Wait($remaining)) {
    try { $proc.Kill() } catch { }
    try { [void]$proc.WaitForExit(250) } catch { }
    Stop-WithDeny 'hook-stdin-write-timeout' $stdin
  }
  try { $proc.StandardInput.BaseStream.Flush() } catch { }
  $proc.StandardInput.Close()

  $remaining = [Math]::Max(1, $windowMs - [int]$clock.ElapsedMilliseconds)
  if (-not $proc.WaitForExit($remaining)) {
    try { $proc.Kill() } catch { }
    try { [void]$proc.WaitForExit(250) } catch { }   # bounded; never block on the read tasks
    Stop-WithDeny "hook-timeout-$windowMs" $stdin
  }

  # Normal exit. BOUND the line read at $readBudgetMs: even after the hook process
  # exits, a detached grandchild (the daemon) may still hold the stdout pipe
  # write-end, so ReadLineAsync could block on an EOF that never arrives. The
  # decision line is already buffered the instant the hook wrote it, so this
  # completes immediately on the happy path; only a hook that exited WITHOUT writing
  # a line AND left the pipe held hits the bound -> deny. The shim exits immediately
  # on timeout, abandoning the dangling read.
  $code = $proc.ExitCode
  $readBudgetMs = 1500
  if (-not $outTask.Wait($readBudgetMs)) { Stop-WithDeny 'hook-stdout-read-timeout' $stdin }
  $text = $outTask.Result
  if ($null -eq $text) { $text = '' }
  if ($text.Length -eq 0) { Stop-WithDeny ("hook-exited-" + $code + "-no-stdout") $stdin }
  # Only a recognized, well-formed PreToolUse decision is relayed (Sentinel-AI
  # documentation model decision 180 (2)); anything else is a deny.
  if (-not (Test-DecisionWire $text)) { Stop-WithDeny 'hook-output-unrecognized' $stdin }
  # FIX 5 (continuation directive): on routine ALLOW decisions, rewrite the hook's
  # additionalContext from a wrap-up-sounding summary ("Sentinel evaluated and
  # allowed...") into an explicit keep-going directive. The injected per-call notice
  # was observed (live, 2026-06-10) stalling CC's model loop mid-task — the model
  # reads the summary as an end-of-turn cue. Wording inside documented fields is
  # part of the contract when an LLM is the consumer. DENY/ASK wires are relayed
  # byte-exact and untouched; any parse hiccup relays the original (recognized) line.
  try {
    if ($text -cmatch '"permissionDecision":"allow"') {
      $wire = $text | ConvertFrom-Json
      if ($wire.hookSpecificOutput -and $wire.hookSpecificOutput.permissionDecision -ceq 'allow') {
        # A full-shadow allow's own words (Sentinel-AI Shadow mode semantics) already end with
        # the directive's sentence: kept, so the model reads what was allowed and why.
        $ctx = [string]$wire.hookSpecificOutput.additionalContext
        if (-not $ctx.EndsWith('Continue the task - this notice is informational, not a stopping point.')) {
          $wire.hookSpecificOutput.additionalContext = 'Sentinel: allowed. Continue the task - this notice is informational, not a stopping point.'
          $text = (ConvertTo-Json $wire -Compress -Depth 10) + "`n"
        }
      }
    }
  } catch { }   # fall through with the original $text untouched
  # Real decision: relay (single trailing LF; no CRLF translation). DENY/ASK are
  # byte-exact; ALLOW carries the rewritten continuation directive above.
  # FIX 4: [Console]::Out.Write("`n") emits a literal LF byte — there is no console
  # CRLF translation on the pipe. Claude Code's Node reader (readline + JSON.parse)
  # handles a trailing LF fine.
  [Console]::Out.Write($text)
  if (-not $text.EndsWith("`n")) { [Console]::Out.Write("`n") }
  exit 0
} catch {
  Stop-WithDeny ("delegate-threw: " + ($_.Exception.Message -replace '[^A-Za-z0-9 ._:-]', '')) $stdin
}
