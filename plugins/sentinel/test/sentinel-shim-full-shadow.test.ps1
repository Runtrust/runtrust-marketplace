# sentinel-shim.ps1 under a verified full-shadow posture (Sentinel-AI Shadow mode semantics,
# issue 707, decision C). The shim's own denies become allows, each with its row, ONLY when the
# Sentinel home's posture.json verifies with .NET's ECDsa as full shadow for config.json's tenant
# and installation against a key compiled into the shim. Every other posture state is today's
# deny. And a full-shadow allow the hook writes keeps its own words through the shim (FIX 5).
#
# Hermetic: a throwaway P-256 key made here, a COPY of the shim with that key in its keyring (the
# shipped shim's keyring is generated from packages/cc-hook/src/posture-keyring.ts), no network.
# Run with Windows PowerShell 5.1:  powershell -NoProfile -File plugins/sentinel/test/sentinel-shim-full-shadow.test.ps1
# Ends with ALL PASS, or exits 1 naming each failed case.

$ErrorActionPreference = 'Continue'
$shim = Join-Path $PSScriptRoot '..\hooks\sentinel-shim.ps1'
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('shim-full-shadow-' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($work)
$script:fail = 0
$script:pass = 0
function Fail([string]$m) { Write-Output "FAIL: $m"; $script:fail = 1 }

function ConvertTo-B64Url([byte[]]$b) { return [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
$utf8 = New-Object System.Text.UTF8Encoding($false)

$ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
$pub = $ec.ExportParameters($false)
$x = ConvertTo-B64Url $pub.Q.X
$y = ConvertTo-B64Url $pub.Q.Y

function New-Posture([string]$tenant, [string]$installation, [string]$full, [string]$issuedAt, [string]$kid = 'posture-test') {
  $h = ConvertTo-B64Url ($utf8.GetBytes('{"alg":"ES256","kid":"' + $kid + '","typ":"sentinel-posture+jws"}'))
  $p = ConvertTo-B64Url ($utf8.GetBytes('{"v":1,"tenantId":"' + $tenant + '","installationId":"' + $installation + '","fullShadow":' + $full + ',"policyVersion":"7","issuedAt":' + $issuedAt + ',"keyId":"' + $kid + '"}'))
  $sig = $ec.SignData([System.Text.Encoding]::ASCII.GetBytes("$h.$p"), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
  return "$h.$p." + (ConvertTo-B64Url $sig)
}

# The shim copy with the test key, whatever the shipped keyring line holds (the owner's keys
# once added; the code review's CR-9).
$shimText = [System.IO.File]::ReadAllText($shim)
$keyLine = '(?m)^\$PostureKeys = .*$'
if ([regex]::Matches($shimText, $keyLine).Count -ne 1) { Fail "the shipped shim has not exactly one keyring line" }
if ($shimText.Contains("'posture-test'")) { Fail "the shipped shim holds the test key" }
$copy = Join-Path $work 'shim.ps1'
$testKeys = "`$PostureKeys = @{ 'posture-test' = @('$x', '$y', 'gw.example'); 'posture-other' = @('$x', '$y', 'stg.example') }"
[System.IO.File]::WriteAllText($copy, [regex]::Replace($shimText, $keyLine, { param($m) $testKeys }), $utf8)

$envelope = '{"session_id":"s","tool_use_id":"tu-shadow","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"C:\\p"}'

function Invoke-Shim([string]$script, [string]$sentinelDir, [string]$hookExe) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
  $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -SentinelHome `"$sentinelDir`" -HookExe `"$hookExe`""
  $psi.UseShellExecute = $false
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $proc = [System.Diagnostics.Process]::Start($psi)
  $proc.StandardInput.Write($envelope); $proc.StandardInput.Close()
  $out = $proc.StandardOutput.ReadToEnd()
  [void]$proc.StandardError.ReadToEnd()
  [void]$proc.WaitForExit(60000)
  return $out.Trim()
}

function New-Home([string]$name, [string]$posture, [string]$endpoint = 'https://gw.example') {
  $d = Join-Path $work $name
  [void][System.IO.Directory]::CreateDirectory($d)
  [System.IO.File]::WriteAllText((Join-Path $d 'config.json'), ('{"endpoint":"' + $endpoint + '","tenantId":"tnt-a","installationId":"ins-a","apiKey":"ey.k.s"}'), $utf8)
  if ($posture) { [System.IO.File]::WriteAllText((Join-Path $d 'posture.json'), $posture, $utf8) }
  return $d
}

function Test-Case([string]$name, [string]$posture, [string]$expect, [string]$script = $copy, [string]$endpoint = 'https://gw.example') {
  $d = New-Home $name $posture $endpoint
  $wire = Invoke-Shim $script $d (Join-Path $d 'bin\missing-hook.exe')
  if ($wire -notmatch ('"permissionDecision":"' + $expect + '"')) { Fail "${name}: wire is not ${expect}: $wire"; return }
  $row = ''
  try { $row = [System.IO.File]::ReadAllText((Join-Path $d 'spool\unconditional-blocks.ndjson')) } catch { }
  if ($expect -eq 'allow') {
    if ($wire -notmatch 'RunTrust is in shadow mode' -or $wire -notmatch 'RunTrust \(shadow mode\)') { Fail "${name}: allow words: $wire"; return }
    if ($wire -match '(?i)retry|rerun|nothing was run|stopped') { Fail "${name}: forbidden word on an allow: $wire"; return }
    if ($row -notmatch '"decision":"block"' -or $row -notmatch '"returnedDecision":"allow"' -or $row -notmatch '"shadowTranslated":true' -or $row -notmatch '"tenantMode":"shadow"') { Fail "${name}: row: $row"; return }
  } else {
    if ($row -notmatch '"returnedDecision":"block"' -or $row -notmatch '"shadowTranslated":false') { Fail "${name}: deny row: $row"; return }
  }
  $script:pass++
}

$valid = New-Posture 'tnt-a' 'ins-a' 'true' '1700000000000'
$parts = $valid.Split('.')
$tampered = $parts[0] + '.' + $parts[1] + '.' + $(if ($parts[2].StartsWith('A')) { 'B' } else { 'A' }) + $parts[2].Substring(1)

Test-Case 'valid' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}') 'allow'
Test-Case 'absent' '' 'deny'
Test-Case 'bad-signature' ('{"posture":"' + $tampered + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'wrong-tenant' ('{"posture":"' + (New-Posture 'tnt-b' 'ins-a' 'true' '1700000000000') + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'wrong-installation' ('{"posture":"' + (New-Posture 'tnt-a' 'ins-b' 'true' '1700000000000') + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'not-full-shadow' ('{"posture":"' + (New-Posture 'tnt-a' 'ins-a' 'false' '1700000000000') + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'superseded' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000001}') 'deny'
Test-Case 'cleared' '{"lastAcceptedIssuedAt":1700000000000}' 'deny'
# A kid no key of this keyring carries (the test engineer's TE-1: the case once reused posture-other).
Test-Case 'unknown-kid' ('{"posture":"' + (New-Posture 'tnt-a' 'ins-a' 'true' '1700000000000' 'posture-absent') + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'other-environment' ('{"posture":"' + (New-Posture 'tnt-a' 'ins-a' 'true' '1700000000000' 'posture-other') + '","lastAcceptedIssuedAt":1700000000000}') 'deny'
Test-Case 'other-environment-on-its-own' ('{"posture":"' + (New-Posture 'tnt-a' 'ins-a' 'true' '1700000000000' 'posture-other') + '","lastAcceptedIssuedAt":1700000000000}') 'allow' $copy 'https://stg.example:443/'
Test-Case 'not-https' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}') 'deny' $copy 'http://gw.example'
Test-Case 'unsigned-field-only' '{"fullShadow":true,"tenantId":"tnt-a","installationId":"ins-a"}' 'deny'
Test-Case 'no-floor' ('{"posture":"' + $valid + '"}') 'deny'
# Signed with the test key, each refused for its own reason (the test engineer's TE-1): another
# alg or typ, a payload keyId that is not the header's kid, a fullShadow that is not literally
# true, a malformed posture, and a posture.json over 16 KiB holding the valid posture. The raw
# signer's control (the shipped header and payload) is the allow, so the cases test the verifier.
function New-PostureRaw([string]$header, [string]$payload) {
  $h = ConvertTo-B64Url ($utf8.GetBytes($header))
  $p = ConvertTo-B64Url ($utf8.GetBytes($payload))
  $sig = $ec.SignData([System.Text.Encoding]::ASCII.GetBytes("$h.$p"), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
  return "$h.$p." + (ConvertTo-B64Url $sig)
}
function Get-Payload([string]$full, [string]$keyId = 'posture-test') {
  return '{"v":1,"tenantId":"tnt-a","installationId":"ins-a","fullShadow":' + $full + ',"policyVersion":"7","issuedAt":1700000000000,"keyId":"' + $keyId + '"}'
}
$hdr = '{"alg":"ES256","kid":"posture-test","typ":"sentinel-posture+jws"}'
$fl = ',"lastAcceptedIssuedAt":1700000000000}'
Test-Case 'raw-control' ('{"posture":"' + (New-PostureRaw $hdr (Get-Payload 'true')) + '"' + $fl) 'allow'
Test-Case 'alg-es384' ('{"posture":"' + (New-PostureRaw '{"alg":"ES384","kid":"posture-test","typ":"sentinel-posture+jws"}' (Get-Payload 'true')) + '"' + $fl) 'deny'
Test-Case 'typ-jwt' ('{"posture":"' + (New-PostureRaw '{"alg":"ES256","kid":"posture-test","typ":"JWT"}' (Get-Payload 'true')) + '"' + $fl) 'deny'
Test-Case 'keyid-not-kid' ('{"posture":"' + (New-PostureRaw $hdr (Get-Payload 'true' 'posture-other')) + '"' + $fl) 'deny'
Test-Case 'fullshadow-string' ('{"posture":"' + (New-PostureRaw $hdr (Get-Payload '"true"')) + '"' + $fl) 'deny'
Test-Case 'fullshadow-one' ('{"posture":"' + (New-PostureRaw $hdr (Get-Payload '1')) + '"' + $fl) 'deny'
Test-Case 'two-segments' ('{"posture":"' + $parts[0] + '.' + $parts[1] + '"' + $fl) 'deny'
Test-Case 'not-base64url' ('{"posture":"' + $valid.Substring(0, 20) + '+' + $valid.Substring(21) + '"' + $fl) 'deny'
Test-Case 'under-16k-control' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000,"pad":"xx"}') 'allow'
Test-Case 'over-16k' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000,"pad":"' + ('x' * 16384) + '"}') 'deny'
Test-Case 'shipped-keyring' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}') 'deny' $shim

# A managed device's posture (decision A). The fleet enrollment stores the machine posture
# (Administrators-owned, beside device.json); the shim seeds this user's posture.json from it when
# it publishes the fleet copy (Sync-ManagedPosture), and its managed deny reads the newer verified
# of the two (Test-ManagedFullShadow), never a machine posture this user's floor supersedes. A
# trusted machine root needs an elevated run (sentinel-shim.Tests.ps1's managed cases); here the
# shim's OWN functions are loaded from the keyed copy by their syntax tree, the machine root's
# trust check stubbed, so the logic runs hermetically unelevated.
$ast = [System.Management.Automation.Language.Parser]::ParseFile($copy, [ref]$null, [ref]$null)
$wanted = @('ConvertFrom-ShimB64Url', 'Get-VerifiedPosture', 'Get-PostureFloor', 'Save-VerifiedPosture', 'Get-PostureFileVerified', 'Test-ManagedFullShadow', 'Sync-ManagedPosture', 'Sync-AbsentManagedPosture', 'Read-ShimJson', 'Get-ShimField')
$defs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $true))
if ($defs.Count -ne $wanted.Count) { Fail "managed: found $($defs.Count) of the $($wanted.Count) functions in the shim" }
foreach ($fd in $defs) { . ([scriptblock]::Create($fd.Extent.Text)) }
$PostureKeys = @{ 'posture-test' = @($x, $y, 'gw.example') }
$homeResolved = $true
$script:MachineTrusted = $true
function Test-MachinePathTrusted([string]$path) { return $script:MachineTrusted }
$mdev = [pscustomobject]@{ tenantId = 'tnt-a'; installationId = 'ins-a'; endpoint = 'https://gw.example' }
$okNewer = New-Posture 'tnt-a' 'ins-a' 'true' '1700000000005'
$off = New-Posture 'tnt-a' 'ins-a' 'false' '1700000000000'
$offNewer = New-Posture 'tnt-a' 'ins-a' 'false' '1700000000005'
function Set-Managed([string]$name, [string]$user, [string]$userFloor, [string]$machine, [string]$machineFloor) {
  $script:SentinelHome = Join-Path $work "m-$name-user"
  $script:machineHome = Join-Path $work "m-$name-machine"
  [void][System.IO.Directory]::CreateDirectory($script:SentinelHome)
  [void][System.IO.Directory]::CreateDirectory($script:machineHome)
  if ($user) { [System.IO.File]::WriteAllText((Join-Path $script:SentinelHome 'posture.json'), ('{"posture":"' + $user + '","lastAcceptedIssuedAt":' + $userFloor + '}'), $utf8) }
  if ($machine) { [System.IO.File]::WriteAllText((Join-Path $script:machineHome 'posture.json'), ('{"posture":"' + $machine + '","lastAcceptedIssuedAt":' + $machineFloor + '}'), $utf8) }
}
function Test-Managed([string]$name, [bool]$want, [string]$user, [string]$userFloor, [string]$machine, [string]$machineFloor, [bool]$trusted = $true) {
  Set-Managed $name $user $userFloor $machine $machineFloor
  $script:MachineTrusted = $trusted
  $SentinelHome = $script:SentinelHome; $machineHome = $script:machineHome
  $got = Test-ManagedFullShadow $mdev
  $script:MachineTrusted = $true
  if ($got -ne $want) { Fail "managed ${name}: Test-ManagedFullShadow is $got, want $want" } else { $script:pass++ }
}
Test-Managed 'machine-alone' $true '' '' $valid '1700000000000'
Test-Managed 'user-alone' $true $valid '1700000000000' '' ''
Test-Managed 'newer-user-enforce' $false $offNewer '1700000000005' $valid '1700000000000'
Test-Managed 'newer-machine-shadow' $true $off '1700000000000' $okNewer '1700000000005'
Test-Managed 'machine-superseded-by-floor' $false $off '1700000000009' $okNewer '1700000000005'
Test-Managed 'untrusted-machine' $false '' '' $valid '1700000000000' $false
Test-Managed 'machine-other-tenant' $false '' '' (New-Posture 'tnt-b' 'ins-a' 'true' '1700000000000') '1700000000000'
Test-Managed 'machine-tampered' $false '' '' $tampered '1700000000000'

function Test-Seed([string]$name, [string]$user, [string]$userFloor, [string]$machine, [string]$machineFloor, [string]$expect, [bool]$trusted = $true) {
  Set-Managed $name $user $userFloor $machine $machineFloor
  $script:MachineTrusted = $trusted
  $SentinelHome = $script:SentinelHome; $machineHome = $script:machineHome
  Sync-ManagedPosture $mdev
  $script:MachineTrusted = $true
  $pf = Join-Path $script:SentinelHome 'posture.json'
  $got = if ([System.IO.File]::Exists($pf)) { [System.IO.File]::ReadAllText($pf).TrimEnd("`n") } else { '' }
  if ($got -cne $expect) { Fail "seed ${name}: user posture is '$got', want '$expect'" } else { $script:pass++ }
}
Test-Seed 'fresh' '' '' $valid '1700000000000' ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}')
Test-Seed 'newer-machine' $off '1700000000000' $okNewer '1700000000005' ('{"posture":"' + $okNewer + '","lastAcceptedIssuedAt":1700000000005}')
Test-Seed 'never-over-newer' $offNewer '1700000000005' $valid '1700000000000' ('{"posture":"' + $offNewer + '","lastAcceptedIssuedAt":1700000000005}')
Test-Seed 'untrusted-machine' '' '' $valid '1700000000000' '' $false
Test-Seed 'machine-unverifiable' '' '' $tampered '1700000000000' ''
$PostureKeys = @{}
Test-Seed 'empty-keyring' '' '' $valid '1700000000000' ''
$PostureKeys = @{ 'posture-test' = @($x, $y, 'gw.example') }

# A fleet copy published before the machine held a posture (a device enrolled by 2.0.0) is seeded
# on a later call when it has no posture.json (the code review's CR-11, the Windows half); an
# existing file, an interactive copy, another tenant's credential or an untrusted machine
# credential is left alone.
function Test-AbsentSeed([string]$name, [string]$enrollment, [string]$userTenant, [string]$existing, [bool]$trusted, [string]$expect) {
  Set-Managed $name $existing '1700000000000' $okNewer '1700000000005'
  [System.IO.File]::WriteAllText((Join-Path $script:machineHome 'device.json'), '{"tenantId":"tnt-a","installationId":"ins-a","endpoint":"https://gw.example"}', $utf8)
  $config = Join-Path $script:SentinelHome 'config.json'
  [System.IO.File]::WriteAllText($config, ('{"enrollment":"' + $enrollment + '","tenantId":"' + $userTenant + '","installationId":"ins-a","endpoint":"https://gw.example"}'), $utf8)
  $script:MachineTrusted = $trusted
  $SentinelHome = $script:SentinelHome; $machineHome = $script:machineHome
  Sync-AbsentManagedPosture
  $script:MachineTrusted = $true
  $pf = Join-Path $script:SentinelHome 'posture.json'
  $got = if ([System.IO.File]::Exists($pf)) { [System.IO.File]::ReadAllText($pf).TrimEnd("`n") } else { '' }
  if ($got -cne $expect) { Fail "absent-seed ${name}: user posture is '$got', want '$expect'" } else { $script:pass++ }
}
Test-AbsentSeed 'fleet-copy-none' 'fleet' 'tnt-a' '' $true ('{"posture":"' + $okNewer + '","lastAcceptedIssuedAt":1700000000005}')
Test-AbsentSeed 'fleet-copy-has-one' 'fleet' 'tnt-a' $valid $true ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}')
Test-AbsentSeed 'interactive-copy' 'interactive' 'tnt-a' '' $true ''
Test-AbsentSeed 'other-tenant' 'fleet' 'tnt-b' '' $true ''
Test-AbsentSeed 'untrusted-machine' 'fleet' 'tnt-a' '' $false ''

# The wiring: the first fleet copy seeds the posture, and the managed deny reads both postures.
$shipped = [System.IO.File]::ReadAllText($shim)
$publish = $shipped.Substring($shipped.IndexOf('function Publish-ManagedCopy('))
$publish = $publish.Substring(0, $publish.IndexOf("`n}`n"))
if ($publish -notmatch "(?s)\[System\.IO\.File\]::Move\(\`$tmp, \`$config\).*credential-state\.json.*Sync-ManagedPosture \`$m") { Fail 'wiring: Publish-ManagedCopy does not seed the posture after publishing the copy' } else { $script:pass++ }
$deny = $shipped.Substring($shipped.IndexOf('function Stop-ManagedDeny('))
$deny = $deny.Substring(0, $deny.IndexOf("`n}`n"))
if ($deny -notmatch 'Test-ManagedFullShadow \$mdev' -or $deny -match 'Test-PostureFullShadow') { Fail 'wiring: Stop-ManagedDeny does not read the newer of the two postures' } else { $script:pass++ }
if ($shipped -notmatch "(?s)Publish-ManagedCopy \`$mc\.Obj \`$recopy\s*\}\s*Sync-AbsentManagedPosture") { Fail 'wiring: the managed block does not seed an absent posture after the copy step' } else { $script:pass++ }

# FIX 5 keeps a full-shadow allow's own words: a hook stub prints one, the shim relays it.
$d = New-Home 'fix5' ''
$stub = Join-Path $d 'hook.cmd'
$line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"RunTrust is in shadow mode: it allowed this Bash call and recorded that. Continue the task - this notice is informational, not a stopping point."},"systemMessage":"RunTrust (shadow mode) allowed this Bash call."}'
[System.IO.File]::WriteAllText($stub, "@echo off`r`necho $line`r`n", [System.Text.Encoding]::ASCII)
$wire = Invoke-Shim $shim $d $stub
if ($wire -notmatch 'it allowed this Bash call and recorded that') { Fail "fix5: the shim replaced a full-shadow allow's words: $wire" } else { $script:pass++ }
$plain = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"Sentinel evaluated and allowed this call."}}'
[System.IO.File]::WriteAllText($stub, "@echo off`r`necho $plain`r`n", [System.Text.Encoding]::ASCII)
$wire = Invoke-Shim $shim $d $stub
if ($wire -notmatch 'Sentinel: allowed\. Continue the task') { Fail "fix5: the continuation rewrite no longer applies: $wire" } else { $script:pass++ }

# The managed deny's EFFECT, end to end (the test engineer's TE-2 (c)): the whole shim runs on a
# managed device whose machine hook exe is missing, so Stop-ManagedDeny decides. With the
# machine's verified full-shadow posture it is the allow with its row; without it, the deny.
# Unelevated: the copy's machine root is a temp folder and its Test-MachinePathTrusted trusts any
# existing path (the trust rule has its own elevated Pester cases, which also run this scenario
# against a real Administrators-owned root).
$rootLine = "`$machineHome = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'RunTrust'"
$trustLine = 'function Test-MachinePathTrusted([string]$path) {'
function New-ManagedCopy([string]$root) {
  $t = [System.IO.File]::ReadAllText($copy)
  foreach ($l in @($rootLine, $trustLine)) {
    if (([regex]::Matches($t, [regex]::Escape($l))).Count -ne 1) { Fail "managed copy: the line is not exactly once: $l"; return $null }
  }
  $t = $t.Replace($rootLine, "`$machineHome = '" + $root.Replace("'", "''") + "'")
  $t = $t.Replace($trustLine, $trustLine + ' return ([System.IO.File]::Exists($path) -or [System.IO.Directory]::Exists($path))')
  $c = Join-Path $root 'shim-managed.ps1'
  [System.IO.File]::WriteAllText($c, $t, $utf8)
  return $c
}
function Test-ManagedEffect([string]$name, [bool]$withPosture, [string]$expect) {
  $root = Join-Path $work ($name + '-root'); $userHome = Join-Path $work ($name + '-user')
  [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'bin'))
  $exp = [DateTimeOffset]::UtcNow.AddDays(30).ToUnixTimeSeconds()
  $jwt = (ConvertTo-B64Url ($utf8.GetBytes('{"alg":"RS256"}'))) + '.' + (ConvertTo-B64Url ($utf8.GetBytes('{"jti":"jti-fs","tenantId":"tnt-a","enrollment":"fleet","exp":' + $exp + ',"iat":' + ($exp - 2592000) + '}'))) + '.sig'
  [System.IO.File]::WriteAllText((Join-Path $root 'managed.json'), '{"schema":1,"tenantId":"tnt-a","installationId":"ins-a","enrolledAtMs":1}', $utf8)
  [System.IO.File]::WriteAllText((Join-Path $root 'device.json'), ('{"endpoint":"https://gw.example","tenantId":"tnt-a","apiKey":"' + $jwt + '","installationId":"ins-a","deviceId":"dev-a","deviceHostname":"win-a","platform":"windows","daemonPath":"C:\\ProgramData\\RunTrust\\bin\\sentinel-cc-daemon-win-x64.exe","environment":"eu1","enrollment":"fleet","lineageId":"machine"}'), $utf8)
  if ($withPosture) { [System.IO.File]::WriteAllText((Join-Path $root 'posture.json'), ('{"posture":"' + $valid + '","lastAcceptedIssuedAt":1700000000000}'), $utf8) }
  $c = New-ManagedCopy $root
  if (-not $c) { return }
  $wire = Invoke-Shim $c $userHome (Join-Path $userHome 'bin\missing-hook.exe')
  if ($wire -notmatch ('"permissionDecision":"' + $expect + '"')) { Fail "${name}: wire is not ${expect}: $wire"; return }
  $row = ''
  try { $row = [System.IO.File]::ReadAllText((Join-Path $userHome 'spool\unconditional-blocks.ndjson')) } catch { }
  if ($row -notmatch 'shim-managed-machine-hook-exe-missing' -or $row -notmatch '"decision":"block"' -or $row -notmatch '"tenantId":"tnt-a"') { Fail "${name}: row is not the managed deny's: $row"; return }
  if ($expect -eq 'allow') {
    if ($wire -notmatch 'RunTrust is in shadow mode') { Fail "${name}: allow words: $wire"; return }
    if ($row -notmatch '"returnedDecision":"allow"' -or $row -notmatch '"shadowTranslated":true' -or $row -notmatch '"tenantMode":"shadow"') { Fail "${name}: row: $row"; return }
  } else {
    if ($row -notmatch '"returnedDecision":"block"' -or $row -notmatch '"shadowTranslated":false') { Fail "${name}: deny row: $row"; return }
  }
  $script:pass++
}
Test-ManagedEffect 'managed-effect-posture' $true 'allow'
Test-ManagedEffect 'managed-effect-none' $false 'deny'

Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
if ($script:fail -ne 0) { Write-Output "sentinel-shim-full-shadow (ps1): FAILED ($($script:pass) passed)"; exit 1 }
Write-Output "sentinel-shim-full-shadow (ps1): ALL PASS ($($script:pass) cases)"
exit 0
