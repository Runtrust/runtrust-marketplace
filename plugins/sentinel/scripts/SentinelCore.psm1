#Requires -Version 5.1
<#
.SYNOPSIS
    SentinelCore — canonical home of the reusable RunTrust/Sentinel installer logic.

.DESCRIPTION
    Extracted (behavior-preserving) from sentinel-install.ps1. Exposes the pure
    helpers (config read/write, device identity, credential liveness, redaction,
    hashing), the side-effecting install primitives (ACL hardening, hook wiring,
    tray autostart/launch, audit-row probe, uninstall), and three orchestration
    entrypoints:

      Invoke-SentinelSetup       — the install flow WITHOUT wiring the cc-hook
                                   into ~/.claude/settings.json. Returns a rich
                                   pscustomobject so a caller can wire the hook
                                   afterward if desired.
      Install-SentinelDeprecated — Invoke-SentinelSetup + Merge-ClaudeHook, i.e.
                                   the original Install-Sentinel end-state.
      Get-SentinelStatus         — defer to the status exe (single source of
                                   truth) for the live connector status.

    Secrets (the install token and the daemon apiKey) are ALWAYS redacted in
    both the console and the install log via Redact-Secret.
#>

# ---------------------------------------------------------------------------
# The posture (Sentinel-AI Shadow mode semantics, issue 707, decision A): each installer stores
# the posture its onboarding response carries before it finishes, so the first developer
# operation already holds it. Invoke-SentinelSetup stores the exchange's in the user's
# posture.json; Invoke-SentinelFleetEnrollCore stores the enrollment's and the refresh's in
# the machine's (Administrators-owned; the shim seeds each user's copy from it). Each verifies
# with the PowerShell shim's own verifier and keyring (one text: the generator copies both from
# plugins/sentinel/hooks/sentinel-shim.ps1) for the credential just bound, and stores by the
# daemon's compare-and-set on issuedAt. Nothing verifies, or the keyring is empty: nothing is
# stored, and the install is exactly as before.
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# Test-PSVersionSupported: pure, testable gate. PowerShell 5.1+ is required.
# ---------------------------------------------------------------------------
function Test-PSVersionSupported {
    [CmdletBinding()]
    param([Parameter(Mandatory)][version]$Version)
    return ($Version -ge [version]'5.1')
}

# ---------------------------------------------------------------------------
# Redact-Secret: collapse a secret to "<prefix6>…(len)" so logs never leak it.
# ---------------------------------------------------------------------------
function Redact-Secret {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline=$true)][AllowNull()][AllowEmptyString()][string]$Secret)
    process {
        if ([string]::IsNullOrEmpty($Secret)) { return '<empty>' }
        $len = $Secret.Length
        $prefixLen = [Math]::Min(6, $len)
        $prefix = $Secret.Substring(0, $prefixLen)
        return ("{0}…({1})" -f $prefix, $len)
    }
}

# ---------------------------------------------------------------------------
# Get-Sha256Hex: lowercase hex SHA-256 of a UTF-8 string. Used for the device
# identity derivation. Pure + deterministic.
# ---------------------------------------------------------------------------
function Get-Sha256Hex {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        $sb = New-Object System.Text.StringBuilder
        foreach ($b in $hash) { [void]$sb.Append($b.ToString('x2')) }
        return $sb.ToString()
    } finally {
        $sha.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Read-SentinelConfig: load + parse $configPath into a hashtable, or @{} when
# the file is absent/empty/unparseable. Never throws. Used by the merge writer
# and the reinstall heuristic so unknown keys (e.g. deviceSalt) survive.
# ---------------------------------------------------------------------------
function Read-SentinelConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ConfigPath)
    if (-not (Test-Path $ConfigPath)) { return @{} }
    try {
        $raw = Get-Content -Raw $ConfigPath
        if ([string]::IsNullOrWhiteSpace($raw)) { return @{} }
        $obj = $raw | ConvertFrom-Json
        $h = ConvertTo-MutableHashtable $obj
        if ($h -is [hashtable]) { return $h }
        return @{}
    } catch {
        return @{}
    }
}

# ---------------------------------------------------------------------------
# Save-SentinelConfig: READ-MODIFY-WRITE merge. Loads the existing config (if
# any), merges $Values over it, and writes the result back — PRESERVING every
# unknown key (especially deviceSalt; dropping it would rotate the device
# identity on the next install). Returns the merged hashtable.
# ---------------------------------------------------------------------------
function Save-SentinelConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][hashtable]$Values
    )
    $merged = Read-SentinelConfig -ConfigPath $ConfigPath
    foreach ($k in $Values.Keys) { $merged[$k] = $Values[$k] }

    $dir = Split-Path -Parent $ConfigPath
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # Use WriteAllText (no BOM) instead of Set-Content -Encoding utf8.
    # On PowerShell 5.1, Set-Content -Encoding utf8 prepends a UTF-8 BOM (EF BB BF),
    # which causes JSON.parse to throw on the daemon/CLI reader side.
    # [System.IO.File]::WriteAllText writes UTF-8 without BOM on both PS 5.1 and PS 7.
    $absPath = [System.IO.Path]::GetFullPath($ConfigPath)
    [System.IO.File]::WriteAllText($absPath, ($merged | ConvertTo-Json -Depth 10))
    return $merged
}

# ---------------------------------------------------------------------------
# Get-SentinelDeviceId: derive a stable device identity for install attribution.
#
#   machineGuid = (Get-ItemProperty HKLM:\...\Cryptography\MachineGuid).MachineGuid
#   hostname    = OS hostname, lowercased + trimmed; empty/control-only -> 'unknown-host'
#   deviceId    = 'dev-' + sha256_hex( hostname + NUL + machineGuid )   (lowercase hex)
#
# Fallback when MachineGuid is unreadable: read-or-generate a random GUID
# persisted to config.json as `deviceSalt` (generated ONCE, reused thereafter),
# and use deviceId = 'dev-' + sha256_hex(hostname + NUL + deviceSalt).
#
# Output ALWAYS matches ^dev-[a-f0-9]{64}$. deviceHostname is the (lowercased,
# or 'unknown-host') hostname, returned separately — it is operator-visible by
# design. machineGuid + hostname are injectable for deterministic Pester tests.
# Returns @{ DeviceId = '<dev-...>'; DeviceHostname = '<host>' }.
# ---------------------------------------------------------------------------
function Get-SentinelDeviceId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConfigPath,
        # Default to the real lookups; tests inject deterministic values.
        # NOTE: do NOT type these [string] — a [string] param coerces a $null
        # default to '' on binding, which would suppress the real lookups and
        # always fall through to the salt path. Keep them untyped so an unset
        # caller leaves them genuinely $null.
        [AllowNull()][AllowEmptyString()]$MachineGuid = $null,
        [AllowNull()][AllowEmptyString()]$Hostname = $null
    )

    # ---- hostname: lowercase + trim; control-only/empty -> 'unknown-host' ----
    # Only auto-resolve when the caller passed nothing at all. An explicitly
    # injected empty string must be honored (drives the unknown-host case).
    if (-not $PSBoundParameters.ContainsKey('Hostname')) {
        try { $Hostname = [System.Net.Dns]::GetHostName() } catch { $Hostname = $null }
        if ([string]::IsNullOrWhiteSpace([string]$Hostname)) {
            try { $Hostname = $env:COMPUTERNAME } catch { $Hostname = $null }
        }
    }
    $hn = if ($null -eq $Hostname) { '' } else { [string]$Hostname }
    # Strip control characters, then trim whitespace.
    $hn = ($hn -replace '[\x00-\x1f\x7f]', '').Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($hn)) { $hn = 'unknown-host' }

    # ---- machineGuid: real lookup unless injected ---------------------------
    # NOTE: MachineGuid is a *value* under the Cryptography key — must be read
    # with -Path <key> -Name MachineGuid. Treating it as a sub-key path
    # (…\Cryptography\MachineGuid) fails ("path does not exist").
    if (-not $PSBoundParameters.ContainsKey('MachineGuid')) {
        try {
            $mg = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction Stop).MachineGuid
            $MachineGuid = [string]$mg
        } catch {
            $MachineGuid = $null
        }
    }
    $MachineGuid = if ($null -eq $MachineGuid) { '' } else { [string]$MachineGuid }

    if (-not [string]::IsNullOrWhiteSpace($MachineGuid)) {
        $deviceId = 'dev-' + (Get-Sha256Hex -Text ($hn + "`0" + $MachineGuid))
        return @{ DeviceId = $deviceId; DeviceHostname = $hn }
    }

    # ---- fallback: persisted deviceSalt (generate once, reuse thereafter) ----
    $cfg = Read-SentinelConfig -ConfigPath $ConfigPath
    $salt = $null
    if ($cfg.ContainsKey('deviceSalt') -and -not [string]::IsNullOrWhiteSpace([string]$cfg['deviceSalt'])) {
        $salt = [string]$cfg['deviceSalt']
    } else {
        $salt = [guid]::NewGuid().ToString()
        # Persist via the merge writer so no other key is dropped.
        [void](Save-SentinelConfig -ConfigPath $ConfigPath -Values @{ deviceSalt = $salt })
    }
    $deviceId = 'dev-' + (Get-Sha256Hex -Text ($hn + "`0" + $salt))
    return @{ DeviceId = $deviceId; DeviceHostname = $hn }
}

# ---------------------------------------------------------------------------
# ConvertFrom-Base64Url: decode a base64url segment (JWT part) to a UTF-8 string.
# Returns $null on any decode failure. Pure; never throws.
# ---------------------------------------------------------------------------
function ConvertFrom-Base64Url {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Segment)
    if ([string]::IsNullOrWhiteSpace($Segment)) { return $null }
    try {
        $s = $Segment.Replace('-', '+').Replace('_', '/')
        switch ($s.Length % 4) {
            2 { $s += '==' }
            3 { $s += '=' }
            1 { return $null }  # invalid base64 length
        }
        $bytes = [System.Convert]::FromBase64String($s)
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch {
        return $null
    }
}

# ---------------------------------------------------------------------------
# Test-SentinelCredentialValid: reinstall liveness heuristic. NO signature
# verification — the installer has no signing secret. We base64url-decode the
# daemon JWT payload (the middle segment of the opaque apiKey), read `exp`, and
# return $true ONLY when:
#   - exp - now  > 24h, AND
#   - the payload carries both `tenantId` and `installationId` claims.
# Returns $false if the apiKey is absent, undecodable, missing/near-exp, or
# missing the required claims. `Now` (ms-since-epoch) is injectable for tests.
# Never throws.
# ---------------------------------------------------------------------------
function Test-SentinelCredentialValid {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$ApiKey,
        [long]$NowMs = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
    )
    if ([string]::IsNullOrWhiteSpace($ApiKey)) { return $false }
    $parts = $ApiKey.Split('.')
    if ($parts.Count -lt 2) { return $false }

    $payloadJson = ConvertFrom-Base64Url -Segment $parts[1]
    if ($null -eq $payloadJson) { return $false }

    $payload = $null
    try { $payload = $payloadJson | ConvertFrom-Json } catch { return $false }
    if ($null -eq $payload) { return $false }

    $names = @($payload.PSObject.Properties.Name)
    if (($names -notcontains 'exp') -or
        ($names -notcontains 'tenantId') -or
        ($names -notcontains 'installationId')) {
        return $false
    }
    if ([string]::IsNullOrWhiteSpace([string]$payload.tenantId) -or
        [string]::IsNullOrWhiteSpace([string]$payload.installationId)) {
        return $false
    }

    # `exp` is seconds-since-epoch per JWT (RFC 7519). Compare in ms.
    $expSec = 0L
    try { $expSec = [long][double]$payload.exp } catch { return $false }
    $expMs = $expSec * 1000L
    $twentyFourHoursMs = 24L * 60L * 60L * 1000L
    return (($expMs - $NowMs) -gt $twentyFourHoursMs)
}

# ---------------------------------------------------------------------------
# Get-JwtExpiryMs: the `exp` claim of an UNVERIFIED JWT payload, in ms since epoch, or 0
# when it cannot be read. `exp` is seconds per RFC 7519; device.json records ms, which is
# the repo's convention for expiring credentials. Pure; never throws.
# ---------------------------------------------------------------------------
function Get-JwtExpiryMs {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Token)
    if ([string]::IsNullOrWhiteSpace($Token)) { return 0 }
    $parts = $Token.Split('.')
    if ($parts.Count -lt 2) { return 0 }
    $json = ConvertFrom-Base64Url -Segment $parts[1]
    if ($null -eq $json) { return 0 }
    try {
        $payload = $json | ConvertFrom-Json
        if ($payload.PSObject.Properties.Name -notcontains 'exp') { return 0 }
        $expSec = [long][double]$payload.exp
        if ($expSec -le 0) { return 0 }
        return $expSec * 1000L
    } catch { return 0 }
}

# Module-wide "log file only" switch. Invoke-SentinelFleetEnroll sets it for its duration
# (restored in a finally): an unattended MDM run's stdout is stored per device by the MDM,
# where tenant admins can read it, so no installer log line may reach the console there.
# The entry point's one success line (stdout) and one redacted failure line (stderr) are
# written by sentinel-install.ps1 itself, not through Write-InstallLog.
$script:SentinelLogFileOnly = $false

# ---------------------------------------------------------------------------
# Write-InstallLog: emit to console AND $SentinelHome\logs\install.log.
# Callers MUST pre-redact any secrets before passing a message here.
# ---------------------------------------------------------------------------
function Write-InstallLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO','WARN','ERROR')][string]$Level = 'INFO',
        [string]$LogFile,
        # Log file only, no console line (e.g. a 429 retry hint, which stays out of the
        # MDM command's captured output).
        [switch]$FileOnly
    )
    $ts = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fffK')
    $line = "[$ts] [$Level] $Message"
    $quiet = $FileOnly -or $script:SentinelLogFileOnly
    if (-not $quiet) {
        switch ($Level) {
            'ERROR' { Write-Host $line -ForegroundColor Red }
            'WARN'  { Write-Host $line -ForegroundColor Yellow }
            default { Write-Host $line }
        }
    }
    if ($LogFile) {
        try {
            $dir = Split-Path -Parent $LogFile
            if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            # No-BOM append: on PS 5.1, Add-Content -Encoding utf8 prepends a UTF-8
            # BOM (EF BB BF) on the first write to a new file. AppendAllText with
            # UTF8Encoding($false) does not. Matches the shim's Write-ShimDiag fix.
            [System.IO.File]::AppendAllText($LogFile, $line + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        } catch {
            if (-not $quiet) {
                Write-Host "[$ts] [WARN] failed to append to log file: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Set-RestrictiveAcl: current user full control, strip inherited broad access.
# Best-effort: warns and continues on failure (never hard-aborts the install).
# ---------------------------------------------------------------------------
function Set-RestrictiveAcl {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$LogFile)
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        # (OI)(CI) are container-only inheritance flags — valid on directories,
        # invalid on files (would yield an ACE that does not actually grant the
        # right). Pick the grant spec based on the target type.
        $isContainer = (Test-Path $Path -PathType Container)
        $grantSpec = if ($isContainer) { "${me}:(OI)(CI)F" } else { "${me}:(F)" }
        # /inheritance:r removes inherited ACEs; then grant the current user full control.
        $out = & icacls "$Path" /inheritance:r /grant:r "$grantSpec" 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-InstallLog -Message "ACL hardening returned non-zero for ${Path}: $out" -Level WARN -LogFile $LogFile
        } else {
            Write-InstallLog -Message "ACL hardened on $Path (user=$me full control, inheritance removed)" -Level INFO -LogFile $LogFile
        }
    } catch {
        Write-InstallLog -Message "ACL hardening failed for ${Path} (continuing): $($_.Exception.Message)" -Level WARN -LogFile $LogFile
    }
}

# ---------------------------------------------------------------------------
# Write-ManagedSettingsDropIn: the Claude Code managed-settings DROP-IN.
# Writes ONE file, <ClaudeCode>\managed-settings.d\50-runtrust.json, so an MDM-enrolled
# machine trusts the RunTrust marketplace and enables the plugin for every local user.
# NEVER touches managed-settings.json; never sets allowManagedHooksOnly.
#   'created'   — the drop-in did not exist
#   'unchanged' — it existed and already carries both keys with the template's values
#   'merged'    — it existed, named NEITHER key, and the two keys were added to it
#   'refused'   — it existed and is not ours to rewrite (a key is already defined, or it
#                 is not a JSON object, or an I/O error) — the caller WARNS and continues
# Never throws. CLAUDE_MANAGED_SETTINGS_HOME overrides the ClaudeCode directory.
# ---------------------------------------------------------------------------
function Write-ManagedSettingsDropIn {
    [CmdletBinding()]
    param([string]$LogFile)

    $base = if ($env:CLAUDE_MANAGED_SETTINGS_HOME) { $env:CLAUDE_MANAGED_SETTINGS_HOME }
            elseif ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'ClaudeCode' }
            else { 'C:\Program Files\ClaudeCode' }
    $dir  = Join-Path $base 'managed-settings.d'
    $path = Join-Path $dir '50-runtrust.json'

    $marketplaces = [ordered]@{ runtrust = [ordered]@{ source = [ordered]@{ source = 'github'; repo = 'runtrust/runtrust-marketplace' } } }
    $plugins      = [ordered]@{ 'sentinel@runtrust' = $true }

    # Atomic publish: write a sibling temp file, then Move-Item -Force over the target, so a
    # crash mid-write can never leave Claude Code a truncated drop-in. WriteAllText, not
    # Set-Content -Encoding utf8: PS 5.1 would prepend a BOM and Claude Code's JSON parse
    # would throw (the no-BOM discipline of Save-SentinelConfig). Move-Item, not the
    # 3-argument [IO.File]::Move overload, which is .NET Core only.
    $publish = {
        param([string]$Text)
        $tmp = "$path.tmp-$PID"
        try {
            [System.IO.File]::WriteAllText($tmp, $Text, (New-Object System.Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $tmp -Destination $path -Force -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            throw
        }
    }

    try {
        if (-not (Test-Path $path)) {
            if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $obj = [ordered]@{ extraKnownMarketplaces = $marketplaces; enabledPlugins = $plugins }
            & $publish ($obj | ConvertTo-Json -Depth 10)
            Write-InstallLog -Message "managed-settings drop-in created at $path" -Level INFO -LogFile $LogFile
            return 'created'
        }

        $existing = $null
        try { $existing = Get-Content -Raw $path | ConvertFrom-Json } catch { $existing = $null }
        if ($null -eq $existing -or -not ($existing -is [pscustomobject])) {
            Write-InstallLog -Message "managed-settings drop-in at $path is not a JSON object; leaving it untouched" -Level WARN -LogFile $LogFile
            return 'refused'
        }

        $names = @($existing.PSObject.Properties.Name)
        $hasM = $names -contains 'extraKnownMarketplaces'
        $hasP = $names -contains 'enabledPlugins'

        if ($hasM -and $hasP) {
            $sameM = ($existing.extraKnownMarketplaces | ConvertTo-Json -Depth 10 -Compress) -eq ($marketplaces | ConvertTo-Json -Depth 10 -Compress)
            $sameP = ($existing.enabledPlugins | ConvertTo-Json -Depth 10 -Compress) -eq ($plugins | ConvertTo-Json -Depth 10 -Compress)
            if ($sameM -and $sameP) {
                Write-InstallLog -Message "managed-settings drop-in at $path already matches; left untouched" -Level INFO -LogFile $LogFile
                return 'unchanged'
            }
        }
        if ($hasM -or $hasP) {
            Write-InstallLog -Message "managed-settings drop-in at $path already defines extraKnownMarketplaces or enabledPlugins and differs; leaving it untouched — add the runtrust marketplace and sentinel@runtrust by hand" -Level WARN -LogFile $LogFile
            return 'refused'
        }

        # Merge exactly the two keys onto the parsed object; every other key survives.
        $merged = [ordered]@{}
        foreach ($n in $names) { $merged[$n] = $existing.$n }
        $merged['extraKnownMarketplaces'] = $marketplaces
        $merged['enabledPlugins'] = $plugins
        & $publish ($merged | ConvertTo-Json -Depth 10)
        Write-InstallLog -Message "managed-settings drop-in at $path merged (two RunTrust keys added)" -Level INFO -LogFile $LogFile
        return 'merged'
    } catch {
        Write-InstallLog -Message "managed-settings drop-in at ${path} could not be written (continuing): $($_.Exception.Message)" -Level WARN -LogFile $LogFile
        return 'refused'
    }
}

# ---------------------------------------------------------------------------
# Get-AuditRowCount: query the hosted console's audit feed for this tenant and
# return @{ Count = <int>; Status = 'ok'|'auth-failed'|'unavailable'|'error';
#           Detail = '<string>' }. Defensive about the response shape: the
# gateway returns { rows: [...], count: N, ... } but we tolerate a bare array
# or a { count } body too. 401 => bad credential ('auth-failed'); 503 => audit
# DB unavailable ('unavailable'). NEVER throws.
# ---------------------------------------------------------------------------
function Get-AuditRowCount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ApiKey
    )
    $uri = "$Endpoint/v1/audit/recent?tenant_id=$TenantId"
    try {
        $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ Authorization = "Bearer $ApiKey" }
        $count = 0
        if ($null -eq $resp) {
            $count = 0
        } elseif ($resp.PSObject.Properties.Name -contains 'rows' -and $null -ne $resp.rows) {
            $count = @($resp.rows).Count
        } elseif ($resp -is [System.Collections.IEnumerable] -and -not ($resp -is [string])) {
            $count = @($resp).Count
        } elseif ($resp.PSObject.Properties.Name -contains 'count' -and $null -ne $resp.count) {
            $count = [int]$resp.count
        } else {
            $count = 0
        }
        return @{ Count = [int]$count; Status = 'ok'; Detail = '' }
    } catch {
        $status = $null
        if ($_.Exception.Response) {
            try { $status = [int]$_.Exception.Response.StatusCode } catch { $status = $null }
        }
        if ($status -eq 401) {
            return @{ Count = -1; Status = 'auth-failed'; Detail = 'audit-auth-failed' }
        } elseif ($status -eq 503) {
            return @{ Count = -1; Status = 'unavailable'; Detail = 'audit-unavailable' }
        }
        return @{ Count = -1; Status = 'error'; Detail = ("audit-error: " + $_.Exception.Message) }
    }
}

# ---------------------------------------------------------------------------
# Invoke-HookExe: pipe a benign PreToolUseInput JSON to the cc-hook exe with
# $env:CLAUDE_PROJECT_DIR set, and return the hook's STDOUT as a single string.
# Factored out as its own seam so the first-decision probe can be unit-tested
# by mocking the hook invocation. The hook ALWAYS exits 0 after writing its
# HookOutput JSON (even when the daemon is unreachable — that surfaces as a
# `sentinel-unavailable` decision in stdout, NOT a nonzero exit), so the exit
# code is deliberately NOT used as a success signal. Throws only when the hook
# cannot be run at all (a missing path); Invoke-FirstDecisionProbe catches it.
# ---------------------------------------------------------------------------
function Invoke-HookExe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HookExePath,
        [Parameter(Mandatory)][string]$ProjectDir
    )
    # The cc-hook logs its events to STDERR and the decision JSON to STDOUT.
    # Force Continue locally: under an inherited $ErrorActionPreference='Stop'
    # (a CI/automation wrapper, or an agent shell), PowerShell would treat the
    # hook's stderr as a TERMINATING NativeCommandError and abort the hook
    # mid-relay — the decision never lands and the probe falsely reports
    # "not confirmed" even though the install is healthy. Continue makes the
    # probe robust to any caller's error preference.
    $ErrorActionPreference = 'Continue'
    $probeInput = [ordered]@{
        session_id  = 'install-firstrun'
        tool_use_id = 'install-probe-1'
        tool_name   = 'Read'
        tool_input  = @{ file_path = 'README.md' }
        cwd         = $ProjectDir
    }
    $json = $probeInput | ConvertTo-Json -Compress -Depth 5
    $prev = $env:CLAUDE_PROJECT_DIR
    $env:CLAUDE_PROJECT_DIR = $ProjectDir
    # Run the hook in System32, never the project directory setup runs in (connector#31):
    # a Bun-compiled hook loads .env / bunfig.toml from its cwd, and the daemon it spawns
    # (which outlives setup) inherits that cwd. Read from the OS, not %SystemRoot%. A
    # relative path is resolved first, against the caller's location.
    try { $HookExePath = (Resolve-Path -LiteralPath $HookExePath -ErrorAction Stop).ProviderPath } catch { }
    $pushed = $false
    try {
        Push-Location -LiteralPath ([Environment]::SystemDirectory)
        $pushed = $true
        # Capture STDOUT ONLY (the decision JSON). Route stderr to $null so the
        # hook's diagnostic logs do not leak into the probe's FirstDecisionDetail,
        # install.log, or the wrapper's returned object. Mirrors Get-SentinelStatus's
        # 2>$null discipline.
        $out = $json | & $HookExePath 2>$null
        return (($out | Out-String).Trim())
    } finally {
        if ($pushed) { Pop-Location }
        $env:CLAUDE_PROJECT_DIR = $prev
    }
}

# ---------------------------------------------------------------------------
# Invoke-FirstDecisionProbe: confirm the first decision ACTUALLY landed in the
# hosted console's audit feed — the real end-to-end signal.
#
# WHY NOT exit-code: the cc-hook binary ALWAYS exits 0 after writing its
# HookOutput JSON, even when the daemon is unreachable (that failure is a
# `sentinel-unavailable` decision in stdout, NOT a nonzero exit). So exit-0 is
# NOT proof a decision was recorded. The authoritative check is: did a NEW
# audit row appear for this tenant after we drove a tool call through the hook?
#
# Flow:
#   1. Snapshot the current audit row count for the tenant (baseline).
#      401 => bad daemon credential  -> Confirmed=$false, detail audit-auth-failed
#      503 => audit DB unavailable   -> Confirmed=$false, detail audit-unavailable
#   2. Invoke the hook with a benign PreToolUseInput. Capture stdout; a
#      `sentinel-unavailable` (or empty/unparseable) stdout is a negative
#      signal recorded in the detail (but step 3 is authoritative).
#   3. Poll audit/recent up to ~10s (10 attempts, 1s apart) for a row count
#      > baseline. New row => Confirmed=$true (audit-row-observed). Timeout =>
#      Confirmed=$false (no-audit-row).
#
# Best-effort — NEVER throws to the caller. Returns @{ Confirmed; Detail }.
# ---------------------------------------------------------------------------
function Invoke-FirstDecisionProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HookExePath,
        [Parameter(Mandatory)][string]$SentinelHome,
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ApiKey,
        [int]$PollAttempts = 15,
        [int]$PollIntervalMs = 1000,
        [string]$LogFile
    )
    try {
        if (-not (Test-Path $HookExePath)) {
            return @{ Confirmed = $false; Detail = 'hook-exe-missing' }
        }

        # ---- 1. Baseline audit row count ----------------------------------
        $baseline = Get-AuditRowCount -Endpoint $Endpoint -TenantId $TenantId -ApiKey $ApiKey
        if ($baseline.Status -eq 'auth-failed') {
            return @{ Confirmed = $false; Detail = 'audit-auth-failed' }
        }
        if ($baseline.Status -eq 'unavailable') {
            return @{ Confirmed = $false; Detail = 'audit-unavailable' }
        }
        if ($baseline.Status -ne 'ok') {
            return @{ Confirmed = $false; Detail = $baseline.Detail }
        }
        $baselineCount = [int]$baseline.Count

        # ---- 2+3. Drive tool calls through the hook + poll for a NEW row --
        # The daemon cold-starts on the FIRST hook call (it spawns a ~118MB
        # self-contained exe that unpacks itself, which can take several
        # seconds). A single cold call may not land a decision before the
        # daemon's pipe is ready, so we RE-DRIVE the benign Read hook on the
        # early poll iterations: the first call spawns the daemon, the warm
        # follow-up calls produce decisions that the gateway audits. Each call
        # is idempotent (a benign Read). The audit row is the authoritative
        # confirmation regardless of which call landed it.
        $hookOut = ''
        for ($i = 0; $i -lt $PollAttempts; $i++) {
            if ($i -lt 5) {
                try { $hookOut = Invoke-HookExe -HookExePath $HookExePath -ProjectDir (Get-Location).Path } catch { $hookOut = '' }
            }
            $poll = Get-AuditRowCount -Endpoint $Endpoint -TenantId $TenantId -ApiKey $ApiKey
            if ($poll.Status -eq 'ok' -and [int]$poll.Count -gt $baselineCount) {
                return @{ Confirmed = $true; Detail = 'audit-row-observed' }
            }
            if ($i -lt ($PollAttempts - 1)) { Start-Sleep -Milliseconds $PollIntervalMs }
        }

        $hookStdout = if ([string]::IsNullOrWhiteSpace($hookOut)) { '<empty>' } else { $hookOut }
        return @{ Confirmed = $false; Detail = ("no-audit-row (hook stdout: " + $hookStdout + ")") }
    } catch {
        return @{ Confirmed = $false; Detail = ("probe-error: " + $_.Exception.Message) }
    }
}

# ---------------------------------------------------------------------------
# Merge-ClaudeHook: idempotently wire the cc-hook into ~/.claude/settings.json.
# ---------------------------------------------------------------------------
function Merge-ClaudeHook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SettingsPath,
        [Parameter(Mandatory)][string]$HookExePath,
        [string]$LogFile
    )
    $dir = Split-Path -Parent $SettingsPath
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    $settings = $null
    if (Test-Path $SettingsPath) {
        $raw = Get-Content -Raw $SettingsPath
        if ($raw -and $raw.Trim().Length -gt 0) {
            try { $settings = $raw | ConvertFrom-Json } catch {
                Write-InstallLog -Message "settings.json was not valid JSON; backing up and recreating" -Level WARN -LogFile $LogFile
                Copy-Item -Path $SettingsPath -Destination ("$SettingsPath.bak." + (Get-Date).ToString('yyyyMMddHHmmss')) -Force
                $settings = $null
            }
        }
    }
    if ($null -eq $settings) { $settings = [pscustomobject]@{} }

    # Convert the whole tree to a mutable hashtable for easy manipulation.
    $h = ConvertTo-MutableHashtable $settings
    if (-not $h.ContainsKey('hooks') -or $null -eq $h['hooks']) { $h['hooks'] = @{} }
    if (-not ($h['hooks'] -is [hashtable])) { $h['hooks'] = ConvertTo-MutableHashtable $h['hooks'] }
    if (-not $h['hooks'].ContainsKey('PreToolUse') -or $null -eq $h['hooks']['PreToolUse']) {
        $h['hooks']['PreToolUse'] = @()
    }

    # Drop any existing Sentinel entry (command contains sentinel-cc-hook).
    $existing = @($h['hooks']['PreToolUse'])
    $kept = @()
    foreach ($entry in $existing) {
        $eh = ConvertTo-MutableHashtable $entry
        $cmds = @()
        if ($eh.ContainsKey('hooks') -and $eh['hooks']) {
            foreach ($hk in @($eh['hooks'])) {
                $hkh = ConvertTo-MutableHashtable $hk
                if ($hkh.ContainsKey('command')) { $cmds += [string]$hkh['command'] }
            }
        }
        if (($cmds -join ' ') -match 'sentinel-cc-hook') {
            # skip — will be re-added fresh
            continue
        }
        $kept += $eh
    }

    # Quote the exe path so it survives a %USERPROFILE% that contains spaces
    # (e.g. C:\Users\John Doe\.sentinel\bin\...). Claude Code's hook runner
    # invokes the command via a shell, so an unquoted path with spaces breaks.
    $quotedCommand = '"' + $HookExePath + '"'
    $sentinelEntry = @{
        matcher = '*'
        hooks   = @(@{ type = 'command'; command = $quotedCommand })
    }
    $kept += $sentinelEntry
    $h['hooks']['PreToolUse'] = $kept

    # No-BOM write so Claude Code's settings.json parser is never tripped by a
    # leading BOM. On PowerShell 5.1, Set-Content -Encoding utf8 prepends a UTF-8
    # BOM (EF BB BF); WriteAllText with UTF8Encoding($false) does not. Matches the
    # discipline in Save-SentinelConfig and Uninstall-Sentinel.
    [System.IO.File]::WriteAllText($SettingsPath, ($h | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))
    Write-InstallLog -Message "cc-hook wired into $SettingsPath (Sentinel PreToolUse entries: 1)" -Level INFO -LogFile $LogFile
}

# ---------------------------------------------------------------------------
# Uninstall-Sentinel: clean teardown — the exact inverse of an install. Stops
# the daemon + tray, removes the tray autostart, unwires ONLY the Sentinel
# cc-hook from settings.json (every other hook/key is preserved), and deletes
# the %USERPROFILE%\.sentinel tree. Idempotent + best-effort; safe to re-run.
# ---------------------------------------------------------------------------
function Uninstall-Sentinel {
    [CmdletBinding()]
    param(
        [string]$SentinelHome = (Join-Path $env:USERPROFILE '.sentinel'),
        [string]$SettingsPath = (Join-Path $env:USERPROFILE '.claude\settings.json')
    )
    Write-Host "Uninstalling RunTrust/Sentinel connector..."

    # 1. Stop the daemon, tray, and any hook process (best-effort).
    foreach ($name in @('sentinel-cc-daemon-win-x64.exe', 'sentinel-tray-win-x64.exe', 'sentinel-cc-hook-win-x64.exe')) {
        try {
            @(Get-CimInstance Win32_Process -Filter "Name='$name'" -ErrorAction SilentlyContinue) | ForEach-Object {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
                Write-Host "  stopped $name (pid $($_.ProcessId))"
            }
        } catch {}
    }

    # 2. Remove the tray autostart (HKCU Run).
    try {
        $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        if ($null -ne (Get-ItemProperty -Path $runKey -Name SentinelTray -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -Path $runKey -Name SentinelTray -ErrorAction SilentlyContinue
            Write-Host "  removed tray autostart (HKCU Run\SentinelTray)"
        }
    } catch {}

    # 3. Unwire ONLY the Sentinel cc-hook from settings.json; keep everything else.
    try {
        if (Test-Path $SettingsPath) {
            $raw = Get-Content -Raw $SettingsPath
            if ($raw -and $raw.Trim().Length -gt 0) {
                $settings = $null
                try { $settings = $raw | ConvertFrom-Json } catch { $settings = $null }
                if ($null -ne $settings) {
                    $h = ConvertTo-MutableHashtable $settings
                    if ($h.ContainsKey('hooks') -and ($h['hooks'] -is [hashtable]) -and $h['hooks'].ContainsKey('PreToolUse')) {
                        $kept = @()
                        foreach ($entry in @($h['hooks']['PreToolUse'])) {
                            $eh = ConvertTo-MutableHashtable $entry
                            $cmds = @()
                            if ($eh.ContainsKey('hooks') -and $eh['hooks']) {
                                foreach ($hk in @($eh['hooks'])) {
                                    $hkh = ConvertTo-MutableHashtable $hk
                                    if ($hkh.ContainsKey('command')) { $cmds += [string]$hkh['command'] }
                                }
                            }
                            if (($cmds -join ' ') -match 'sentinel-cc-hook') { continue } # drop Sentinel entry
                            $kept += $eh
                        }
                        if (@($kept).Count -eq 0) { [void]$h['hooks'].Remove('PreToolUse') } else { $h['hooks']['PreToolUse'] = $kept }
                        if (($h['hooks'] -is [hashtable]) -and $h['hooks'].Count -eq 0) { [void]$h.Remove('hooks') }
                        # No-BOM write so Claude Code's JSON parser is never tripped by a leading BOM.
                        [System.IO.File]::WriteAllText($SettingsPath, ($h | ConvertTo-Json -Depth 20))
                        Write-Host "  unwired cc-hook from $SettingsPath (other hooks preserved)"
                    }
                }
            }
        }
    } catch {
        Write-Host "  WARN: could not edit settings.json: $($_.Exception.Message)"
    }

    # 4. Remove the .sentinel home (config, bin, logs, status, spool).
    try {
        if (Test-Path $SentinelHome) {
            Remove-Item -Path $SentinelHome -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $SentinelHome) {
                Write-Host "  WARN: some files under $SentinelHome are still in use; re-run after closing Claude Code."
            } else {
                Write-Host "  removed $SentinelHome"
            }
        }
    } catch {
        Write-Host "  WARN: could not remove ${SentinelHome}: $($_.Exception.Message)"
    }

    Write-Host "Uninstall complete. In VSCode, run Ctrl+Shift+P -> 'Developer: Reload Window' so the removed hook unloads."
}

# ---------------------------------------------------------------------------
# Set-TrayAutostart: register the tray exe to start on user login via the HKCU
# Run key, idempotently. Writes a SINGLE named value (default 'SentinelTray')
# pointing at the QUOTED tray exe path (survives a %USERPROFILE% with spaces,
# same discipline as Merge-ClaudeHook's quoted hook command). A reinstall
# OVERWRITES the same value (-Force on New-ItemProperty) — never a duplicate.
# Best-effort: warns + RETURNS on failure (never throws — autostart failure
# must not fail the install, mirroring Set-RestrictiveAcl). $RunKeyPath /
# $ValueName are overridable so tests can redirect to a fake hive.
# ---------------------------------------------------------------------------
function Set-TrayAutostart {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrayExePath,
        [string]$LogFile,
        [string]$RunKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        [string]$ValueName  = 'SentinelTray'
    )
    try {
        # Create the Run key if missing (it normally exists, but guard it).
        if (-not (Test-Path $RunKeyPath)) {
            New-Item -Path $RunKeyPath -Force | Out-Null
        }
        # Quote the exe path so it survives a %USERPROFILE% containing spaces
        # (e.g. C:\Users\Jane Doe\.sentinel\bin\...). -Force overwrites the same
        # single value on reinstall (idempotent — no duplicate).
        $quotedPath = '"' + $TrayExePath + '"'
        New-ItemProperty -Path $RunKeyPath -Name $ValueName -Value $quotedPath -PropertyType String -Force | Out-Null
        Write-InstallLog -Message "Tray autostart registered: $RunKeyPath\$ValueName -> $TrayExePath" -Level INFO -LogFile $LogFile
    } catch {
        Write-InstallLog -Message "Tray autostart registration failed for ${ValueName} (continuing): $($_.Exception.Message)" -Level WARN -LogFile $LogFile
        return
    }
}

# ---------------------------------------------------------------------------
# Start-TrayHelper: fire-and-forget launch of the tray exe immediately after
# install so the user sees the RunTrust status icon without waiting for next
# login. Best-effort: a missing exe or a launch failure logs a WARN and returns
# $false — it NEVER throws, mirroring Set-RestrictiveAcl / Set-TrayAutostart.
# Returns $true when Start-Process actually succeeded, $false otherwise (exe
# missing or launch threw). The caller uses this to print an accurate console
# line — suppressing the false "tray started" claim on a skipped launch.
# ---------------------------------------------------------------------------
function Start-TrayHelper {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrayExePath,
        [string]$LogFile
    )
    if (-not (Test-Path $TrayExePath)) {
        Write-InstallLog -Message "Tray exe not found, skipping launch: $TrayExePath" -Level WARN -LogFile $LogFile
        return $false
    }
    try {
        Start-Process -FilePath $TrayExePath
        Write-InstallLog -Message "Tray launched: $TrayExePath" -Level INFO -LogFile $LogFile
        return $true
    } catch {
        Write-InstallLog -Message "Tray launch failed (continuing): $($_.Exception.Message)" -Level WARN -LogFile $LogFile
        return $false
    }
}

# ---------------------------------------------------------------------------
# ConvertTo-MutableHashtable: deep-convert PSCustomObject/array into hashtables
# so we can merge/edit settings.json freely. Arrays are preserved as arrays.
# ---------------------------------------------------------------------------
function ConvertTo-MutableHashtable {
    param([Parameter(ValueFromPipeline=$true)]$InputObject)
    process {
        if ($null -eq $InputObject) { return $null }
        if ($InputObject -is [hashtable]) {
            $h = @{}
            foreach ($k in $InputObject.Keys) { $h[$k] = ConvertTo-MutableHashtable $InputObject[$k] }
            return $h
        }
        if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
            $h = @{}
            foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-MutableHashtable $p.Value }
            return $h
        }
        if ($InputObject -is [System.Collections.IEnumerable] -and -not ($InputObject -is [string])) {
            $arr = @()
            foreach ($item in $InputObject) { $arr += ,(ConvertTo-MutableHashtable $item) }
            return ,$arr
        }
        return $InputObject
    }
}

# ---------------------------------------------------------------------------
# Invoke-SentinelSetup: the install flow WITHOUT wiring the cc-hook into
# ~/.claude/settings.json (section 5 omitted). This is the exact body of the
# original Install-Sentinel with only the Merge-ClaudeHook call removed; the
# returned object is EXTENDED with SettingsPath/LogFile/Probe so a
# caller (e.g. Install-SentinelDeprecated) can wire the hook afterward. The
# daemon credential (ApiKey) is deliberately NOT returned (see the SECURITY
# note in the return block).
#
# This reordering is behavior-preserving: the first-decision probe drives the
# hook EXE directly via Invoke-HookExe (NOT through settings.json), so wiring
# the hook after the probe changes no result.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Test-SentinelEndpoint: the endpoint rule (Mac connector install, decisions 14
# and 15) — the same rule the bash scripts apply (sentinel_endpoint_normalize in
# sentinel-setup.sh): an absolute http(s) URL whose host is DNS labels (letters,
# digits, hyphens; no leading or trailing hyphen; at most 63 chars each) with an
# optional port; no user info, query or fragment; no whitespace or control
# character anywhere; an optional path. IPv4 and IPv6 literals are refused —
# they have no DNS label, and the host's first label is the `environment` this
# install writes on every decision. Stricter than the gateway's own rule for its
# SENTINEL_PUBLIC_ENDPOINT (auth-reenroll.ts checks the first label's charset
# and refuses IP literals) — every plan environment's value passes both. Returns
# the endpoint with its trailing slashes removed; throws with the reason — the
# Install-page message when it is empty. No default anywhere: no endpoint, no
# setup.
# ---------------------------------------------------------------------------
function Test-SentinelEndpoint {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$Endpoint)
    if ([string]::IsNullOrWhiteSpace($Endpoint)) {
        throw "no endpoint given — copy the command from your console's Install page"
    }
    if ($Endpoint -match '[\s\p{C}]') { throw "endpoint must not contain whitespace or control characters: '$Endpoint'" }
    $u = $null
    if (-not [uri]::TryCreate($Endpoint, [System.UriKind]::Absolute, [ref]$u) -or
        ($u.Scheme -ne 'http' -and $u.Scheme -ne 'https')) {
        throw "endpoint must be an absolute http(s):// URL, got '$Endpoint' — copy the command from your console's Install page"
    }
    if ($u.UserInfo) { throw "endpoint must not carry user info: '$Endpoint'" }
    if ($u.Query -or $u.Fragment) { throw "endpoint must not carry a query or fragment: '$Endpoint'" }
    if ($u.HostNameType -eq [System.UriHostNameType]::IPv4 -or $u.HostNameType -eq [System.UriHostNameType]::IPv6) {
        throw "endpoint host is an IP literal and has no DNS label: '$Endpoint' — use a hostname"
    }
    $labelRe = '^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
    if ($u.HostNameType -ne [System.UriHostNameType]::Dns -or $u.Host -notmatch $labelRe) {
        throw "endpoint host must be a hostname of DNS labels (letters, digits, hyphens): '$Endpoint'"
    }
    # [uri] reads an empty port ('https://host:') as the scheme default; the bash rule refuses it.
    $authority = ($Endpoint -replace '^[A-Za-z]+://', '') -replace '[/?#].*$', ''
    if ($authority.EndsWith(':') -or $u.Port -lt 1 -or $u.Port -gt 65535) { throw "endpoint port must be 1-65535: '$Endpoint'" }
    return $Endpoint.TrimEnd('/')
}

# ---------------------------------------------------------------------------
# Get-SentinelEnvironmentLabel: the endpoint host's first DNS label, lowercased —
# the `environment` this install writes (decision 14: eu1 / sentinel-staging /
# localhost, verbatim from the host; no lookup table, no default). Applies
# Test-SentinelEndpoint first, so an IP literal or a bad URL throws the same way.
# ---------------------------------------------------------------------------
function Get-SentinelEnvironmentLabel {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Endpoint)
    $u = [uri](Test-SentinelEndpoint -Endpoint $Endpoint)
    return $u.Host.Split('.')[0].ToLowerInvariant()
}

# ---------------------------------------------------------------------------
# Set-RestrictiveMachineAcl: the MACHINE-scoped ACL — SYSTEM and
# Administrators FullControl, Users ReadAndExecute on containers and Read on files,
# inherited broad access stripped. Distinct from Set-RestrictiveAcl, which grants the
# CURRENT user full control: that is wrong here, because the current user is SYSTEM and
# every local user must be able to READ device.json (decision D3 — the device is the
# trust boundary, and each user's first use copies the credential).
# Well-known SIDs, never display names: this runs on non-English Windows too.
# Never throws: warns and RETURNS [bool] — $true only when the path ends up owned by
# Administrators or SYSTEM AND the grant AND the foreign-ACE removal all succeeded. The
# caller decides; Invoke-SentinelFleetEnroll fails closed on $false.
# ---------------------------------------------------------------------------
function Set-RestrictiveMachineAcl {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path, [string]$LogFile)
    try {
        $isContainer = (Test-Path $Path -PathType Container)
        # (OI)(CI) are container-only inheritance flags — invalid on a file.
        $system = if ($isContainer) { '*S-1-5-18:(OI)(CI)F' }     else { '*S-1-5-18:(F)' }
        $admins = if ($isContainer) { '*S-1-5-32-544:(OI)(CI)F' } else { '*S-1-5-32-544:(F)' }
        $users  = if ($isContainer) { '*S-1-5-32-545:(OI)(CI)RX' } else { '*S-1-5-32-545:(R)' }
        # Take ownership first: a standard user may pre-create the directory under
        # %ProgramData%, and an owner keeps WRITE_DAC whatever the DACL says, so it could
        # re-ACL the path and replace device.json. Not recursive, matching the grant below.
        # Needs elevation; an unelevated run warns, still applies the grant, and reports
        # failure unless the path was already owned by Administrators or SYSTEM.
        $owned = $true
        $ownOut = & icacls "$Path" /setowner '*S-1-5-32-544' 2>&1
        if ($LASTEXITCODE -ne 0) {
            $owned = $false
            try {
                $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
                $owned = ($ownerSid -eq 'S-1-5-18' -or $ownerSid -eq 'S-1-5-32-544')
            } catch { $owned = $false }
            Write-InstallLog -Message "machine ACL setowner to Administrators returned non-zero for ${Path} (continuing; already admin/SYSTEM-owned=$owned): $ownOut" -Level WARN -LogFile $LogFile
        }
        # Narrow FIRST, never widen: /inheritance:r drops the inherited %ProgramData% ACEs and
        # /grant:r sets the three allowlisted grants in one call (no /reset, which would
        # re-inherit the parent's "Users may create" ACEs for a moment).
        $out = & icacls "$Path" /inheritance:r /grant:r $system /grant:r $admins /grant:r $users 2>&1
        $grantOk = ($LASTEXITCODE -eq 0)
        if (-not $grantOk) {
            Write-InstallLog -Message "machine ACL hardening returned non-zero for ${Path}: $out" -Level WARN -LogFile $LogFile
        }
        # Then remove every remaining EXPLICIT ACE that is not an allowlisted grant: /grant:r
        # only replaces the NAMED trustees' grants, so a planted Everyone:F, Authenticated
        # Users:F or per-user ACE (or a deny on an allowlisted SID) would otherwise survive.
        $pruneOk = $false
        if ($grantOk) {
            try {
                $allow = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545')
                $pruneOk = $true
                $rules = @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
                foreach ($r in $rules) {
                    $sid = $r.IdentityReference.Value
                    $mode = $null
                    if ($allow -notcontains $sid) { $mode = '/remove' }
                    elseif ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { $mode = '/remove:d' }
                    if (-not $mode) { continue }
                    $rmOut = & icacls "$Path" $mode "*$sid" 2>&1
                    if ($LASTEXITCODE -ne 0) {
                        $pruneOk = $false
                        Write-InstallLog -Message "machine ACL could not remove a foreign ACE ($sid) on ${Path}: $rmOut" -Level WARN -LogFile $LogFile
                    }
                }
                # Verify the end state rather than trusting each exit code.
                $left = @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                    ($allow -notcontains $_.IdentityReference.Value) -or
                    ($_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny)
                })
                if ($left.Count -gt 0) {
                    $pruneOk = $false
                    Write-InstallLog -Message "machine ACL on $Path still carries $($left.Count) non-allowlisted ACE(s)" -Level WARN -LogFile $LogFile
                }
            } catch {
                $pruneOk = $false
                Write-InstallLog -Message "machine ACL foreign-ACE removal failed for ${Path}: $($_.Exception.Message)" -Level WARN -LogFile $LogFile
            }
        }
        if ($grantOk -and $pruneOk) {
            Write-InstallLog -Message "machine ACL set on $Path (SYSTEM+Administrators full, Users read)" -Level INFO -LogFile $LogFile
        }
        return [bool]($owned -and $grantOk -and $pruneOk)
    } catch {
        Write-InstallLog -Message "machine ACL hardening failed for ${Path} (continuing): $($_.Exception.Message)" -Level WARN -LogFile $LogFile
        return $false
    }
}

# ---------------------------------------------------------------------------
# Get-SentinelMachinePathRefusal: why a machine-root path must NOT be used, or $null when
# it may. Standard users can create folders under %ProgramData%, so a pre-existing root is
# a squat candidate: refused when it is a junction/symlink/other reparse point (writes would
# land wherever it points) or, unless -ReparseOnly, when its owner is not SYSTEM (S-1-5-18)
# or Administrators (S-1-5-32-544) — an owner keeps WRITE_DAC whatever the DACL says. An
# absent path is fine (the caller creates it). Never throws; an uninspectable path is
# refused. -ReparseOnly is for a directory this run has just created or will re-own.
# ---------------------------------------------------------------------------
function Get-SentinelMachinePathRefusal {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$ReparseOnly)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return 'is a junction, symlink or other reparse point'
        }
        if (-not $item.PSIsContainer) { return 'exists and is not a directory' }
        if ($ReparseOnly) { return $null }
        $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -ne 'S-1-5-18' -and $ownerSid -ne 'S-1-5-32-544') {
            return "is owned by $ownerSid, not SYSTEM or Administrators"
        }
        return $null
    } catch {
        return "could not be inspected ($($_.Exception.Message))"
    }
}

# ---------------------------------------------------------------------------
# Test-SentinelTrustedOwner: $true when the file or directory at -Path is owned by SYSTEM
# (S-1-5-18) or Administrators (S-1-5-32-544) and is not a reparse point. A machine file a
# standard user owns (they keep WRITE_DAC over it) may have been planted, so it is not
# trusted. Never throws; $false on any error.
# ---------------------------------------------------------------------------
function Test-SentinelTrustedOwner {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        return [bool]($ownerSid -eq 'S-1-5-18' -or $ownerSid -eq 'S-1-5-32-544')
    } catch {
        return $false
    }
}

# ---------------------------------------------------------------------------
# New-SentinelMachineDirectory: create a machine directory WITH its final DACL in one call
# ([IO.Directory]::CreateDirectory(path, DirectorySecurity), .NET Framework / PS 5.1):
# protected (no inheritance from %ProgramData%, whose ACEs let Users create files), granting
# exactly SYSTEM and Administrators FullControl and Users ReadAndExecute, container+object
# inherit. Owner Administrators when the process may assign it; otherwise the creator, and
# Set-RestrictiveMachineAcl's /setowner decides. There is never a moment where a local user
# could plant a file in it. Throws on failure.
# ---------------------------------------------------------------------------
function New-SentinelMachineDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $build = {
        param([bool]$WithOwner)
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $none = [System.Security.AccessControl.PropagationFlags]::None
        foreach ($pair in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
            $sid = New-Object System.Security.Principal.SecurityIdentifier $pair[0]
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid,
                [System.Security.AccessControl.FileSystemRights]$pair[1], $inherit, $none,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $sec.AddAccessRule($rule)
        }
        if ($WithOwner) { $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544')) }
        return $sec
    }
    try {
        [void][System.IO.Directory]::CreateDirectory($Path, (& $build $true))
    } catch {
        # Not allowed to assign Administrators as owner (e.g. an unelevated test run).
        [void][System.IO.Directory]::CreateDirectory($Path, (& $build $false))
    }
}

# ---------------------------------------------------------------------------
# Write-SentinelMachineDeviceJson: the machine device.json writer (written
# atomically, temp + rename). Merges $Values over the existing file (unknown keys such as
# deviceSalt survive), writes the whole document UTF-8 without a BOM to a fresh, uniquely
# named temp file in the SAME directory (FileMode CreateNew: never opens, appends to or
# partially overwrites an existing file or a planted link), then publishes it with
# Move-Item -Force. Move-Item, not the 3-argument [IO.File]::Move overload (.NET Core only).
# Throws on failure after removing its temp file.
# ---------------------------------------------------------------------------
function Write-SentinelMachineDeviceJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][hashtable]$Values
    )
    $merged = Read-SentinelConfig -ConfigPath $Path
    foreach ($k in $Values.Keys) { $merged[$k] = $Values[$k] }
    $absPath = [System.IO.Path]::GetFullPath($Path)
    $dir = Split-Path -Parent $absPath
    $tmp = Join-Path $dir ('.device.json.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($merged | ConvertTo-Json -Depth 10))
        $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally { $fs.Dispose() }
        Move-Item -LiteralPath $tmp -Destination $absPath -Force -ErrorAction Stop
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw
    }
}

# ---------------------------------------------------------------------------
# Write-SentinelManagedMarker: the machine managed.json writer. The marker is what makes the
# device MANAGED to the shim (sentinel-shim.ps1: the trust root and managed.json both
# trusted), so a managed device whose user has no usable credential DENIES instead of
# falling through to the "not configured" allow. It holds no secret:
#   { "schema": 1, "tenantId", "installationId", "enrolledAtMs" }
# installationId is a local diagnostic (exit 8's message names it); nothing sends it to the
# server. Written like device.json: the whole document, UTF-8 without a BOM, to a fresh
# same-directory temp file (FileMode CreateNew), published with Move-Item -Force. Throws on
# failure after removing its temp file; the caller hardens it (Set-RestrictiveMachineAcl).
# ---------------------------------------------------------------------------
function Write-SentinelManagedMarker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowEmptyString()][string]$TenantId,
        [AllowEmptyString()][string]$InstallationId,
        [long]$EnrolledAtMs = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
    )
    $doc = [ordered]@{ schema = 1; tenantId = $TenantId; installationId = $InstallationId; enrolledAtMs = $EnrolledAtMs }
    $absPath = [System.IO.Path]::GetFullPath($Path)
    $dir = Split-Path -Parent $absPath
    $tmp = Join-Path $dir ('.managed.json.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($doc | ConvertTo-Json -Depth 5))
        $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally { $fs.Dispose() }
        Move-Item -LiteralPath $tmp -Destination $absPath -Force -ErrorAction Stop
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw
    }
}

# ---------------------------------------------------------------------------
# Get-SentinelHttpFailure: classify an Invoke-RestMethod / Invoke-WebRequest failure for the
# unattended exit codes. Status comes from the WebException response when there is one,
# else from a "(NNN)"-style number in the message; the gateway's JSON `error` and
# `retryAfterMs` come from ErrorDetails. Unreachable = no HTTP response at all (DNS, connect,
# TLS, timeout) or any 5xx (the service failing; only 4xx are verdicts). Never throws. The
# message is the transport's own text, which never carries the request body.
# ---------------------------------------------------------------------------
function Get-SentinelHttpFailure {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$ErrorRecord)
    $ex = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    $msg = [string]$ex.Message
    $status = 0
    $hasResponse = $false
    try {
        if ($ex -is [System.Net.WebException] -and $null -ne $ex.Response) {
            $hasResponse = $true
            $status = [int]$ex.Response.StatusCode
        }
    } catch { $status = 0 }
    if ($status -eq 0 -and $msg -match '(?<![\d.:])([45]\d\d)(?![\d.])') { $status = [int]$Matches[1] }
    $code = ''
    $retryAfterMs = $null
    $details = ''
    try {
        if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $null -ne $ErrorRecord.ErrorDetails) {
            $details = [string]$ErrorRecord.ErrorDetails.Message
        }
    } catch { $details = '' }
    if ($details) {
        try {
            $j = $details | ConvertFrom-Json
            $names = @($j.PSObject.Properties.Name)
            if ($names -contains 'error') { $code = [string]$j.error }
            if ($names -contains 'retryAfterMs') { $retryAfterMs = $j.retryAfterMs }
        } catch { }
    }
    if (-not $code -and $msg -match '(refresh-conflict|lineage-limit|lineage-required|auth-failed|invalid-enrollment-key|rate-limited)') {
        $code = $Matches[1]
    }
    $unreachable = $false
    if ($status -eq 0) {
        if ($ex -is [System.Net.WebException] -and -not $hasResponse) { $unreachable = $true }
        elseif ($msg -match '(?i)(could not be resolved|no such host|unable to connect|timed out|actively refused|connection was closed|connection.*reset|name or service not known|could not establish trust)') { $unreachable = $true }
    } elseif ($status -ge 500) {
        # Any 5xx is the service failing, not a verdict on the key or token: spend nothing.
        $unreachable = $true
    }
    return [pscustomobject]@{ Status = $status; Error = $code; RetryAfterMs = $retryAfterMs; Unreachable = $unreachable; Message = $msg }
}

# ---------------------------------------------------------------------------
# Resolve-SentinelEnrollmentKey: EXACTLY ONE of -EnrollmentKeyFile, -FromStdin or
# -EnrollmentKey. The templates and the docs use stdin or a file, which keeps
# the key out of process argv, `ps` output and command history — the same rule
# sentinel-setup.sh applies to the install token. -EnrollmentKey exists for PARITY ONLY:
# nothing this run ships or documents passes it. None, more than one, or a key
# that is not a single word (a whole command line pasted into the field) is a usage error,
# exit code 2. Every throw carries $_.Exception.Data['SentinelExitCode'].
# Normalization (identical on macOS): trim whitespace/CR/LF -> strip ONE wrapping pair of
# matching quotes -> trim again. The key itself is never echoed, logged or put in an error.
# ---------------------------------------------------------------------------
function Resolve-SentinelEnrollmentKey {
    [CmdletBinding()]
    param(
        [string]$EnrollmentKey,
        [string]$EnrollmentKeyFile,
        [switch]$FromStdin
    )
    function New-KeyError([string]$Message) {
        $ex = New-Object System.Exception $Message
        $ex.Data['SentinelExitCode'] = 2
        return $ex
    }
    $sources = @()
    if (-not [string]::IsNullOrWhiteSpace($EnrollmentKey)) { $sources += 'argv' }
    if (-not [string]::IsNullOrWhiteSpace($EnrollmentKeyFile)) { $sources += 'file' }
    if ($FromStdin) { $sources += 'stdin' }
    if ($sources.Count -ne 1) {
        throw (New-KeyError "pass exactly one of -EnrollmentKeyFile, -EnrollmentKeyStdin or -EnrollmentKey (got $($sources.Count))")
    }
    $key = switch ($sources[0]) {
        'argv'  { $EnrollmentKey }
        'file'  {
            # -LiteralPath: `[` and `*` in a path are not wildcards. A directory, a locked or
            # access-denied file is the same usage error as a missing one (path only, never the key).
            if (-not (Test-Path -LiteralPath $EnrollmentKeyFile -PathType Leaf)) { throw (New-KeyError "-EnrollmentKeyFile not found or not a file: $EnrollmentKeyFile") }
            try { [System.IO.File]::ReadAllText($EnrollmentKeyFile) }
            catch { throw (New-KeyError "-EnrollmentKeyFile could not be read: $EnrollmentKeyFile") }
        }
        'stdin' { [Console]::In.ReadToEnd() }
    }
    # A BOM-prefixed key file or piped input (Out-File / Set-Content on PS 5.1) carries a
    # leading U+FEFF, which is not whitespace to Trim() and would fail the single-word check.
    # Mirrored by the macOS resolver.
    $key = [string]$key
    if ($sources[0] -ne 'argv' -and $key.Length -gt 0 -and $key[0] -eq [char]0xFEFF) {
        $key = $key.Substring(1)
    }
    # A secure Command Variable, a Set-Content key file and a piped echo all arrive with a
    # trailing newline; a key sent with one appended is a silent 401 that reads as revoked.
    $key = ([string]$key).Trim()
    if ($key.Length -ge 2 -and (($key[0] -eq "'" -and $key[-1] -eq "'") -or ($key[0] -eq '"' -and $key[-1] -eq '"'))) {
        $key = $key.Substring(1, $key.Length - 2).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($key) -or $key -match '[\s\p{C}]' -or $key.StartsWith('-')) {
        throw (New-KeyError 'the enrollment key must be a single word — pass it on stdin or in a file')
    }
    return $key
}

# ---------------------------------------------------------------------------
# Invoke-SentinelFleetEnroll: unattended, MACHINE-scoped enrollment (docs/domain/context-map.md § Fleet enrollment).
#
# Runs as NT AUTHORITY\SYSTEM from an MDM command with nobody logged in, so — unlike
# Invoke-SentinelSetup — it touches NO user profile, NO HKCU autostart, NO tray launch
# and NO first-decision probe. It writes one machine credential that every local user's
# first Claude Code use copies into their own config (the shim's per-user activation).
#
# Machine root: [Environment]::GetFolderPath('CommonApplicationData')\RunTrust, the one root
# the shim reads; no environment variable selects it (tests pass -MachineHome). A
# pre-existing root that is a reparse point or is not owned by SYSTEM/Administrators is a
# squat and is refused (exit 3) before anything is written there. The root, bin\ and logs\
# are hardened before any network call, and device.json and managed.json right after each
# is written; a hardening failure is exit 3, and the just-written file is deleted first.
#
# managed.json (Write-SentinelManagedMarker; no secret) makes the device MANAGED to the
# shim. It is published after every successful enrollment, once device.json is published and
# before any later step can fail, and by any run that finds a trusted device.json holding an
# apiKey and no marker, usable or not. Nothing but an administrator removes it.
#
# Idempotent, because the JumpCloud template is a REPEATING command (D9):
#   > 7 days left on device.json's token, no -Force -> 'already-enrolled'; asks the server
#                                                      nothing, so it claims nothing about
#                                                      a revoke
#   <= 7 days left and not expired                  -> POST /v1/install/refresh with
#                                                      device.json's lineageId (one 409
#                                                      refresh-conflict retry, then one
#                                                      adoption under machine-<guid>)
#   anything else, previously enrolled, no -Force   -> exit 8: no key use, no credential
#   never enrolled (no trusted managed.json and no
#   trusted device.json apiKey), or -Force          -> POST /v1/fleet/enroll
# Binaries are downloaded and ALL verified before the key is redeemed (a checksum failure
# never spends a key use) and placed only after it is accepted.
#
# The result says only what enrollment proves: Result 'enrolled', 'refreshed' or
# 'already-enrolled' means the credential is provisioned and the binaries placed;
# ManagedSettings is the drop-in writer's result ('created', 'unchanged', 'merged' or
# 'refused'). Neither says hook activation on this device was verified: nothing here can.
#
# Exit codes on $_.Exception.Data['SentinelExitCode']: 2 usage, 3 not elevated / unsafe
# machine root / hardening failed, 4 download/checksum or binary placement, 5 enrollment
# refused (the key was not accepted, 401; or the request was rate-limited, 429 - the next
# run retries, so wait for it before rotating the key; or another HTTP refusal - the
# message says which), 6 endpoint unreachable or a refresh race (the next run decides), 8
# an operator must act (a previously enrolled device's machine credential is revoked,
# expired, refused or unreadable). sentinel-install.ps1 maps a 'refused' ManagedSettings to
# exit 7. The enrollment key and the apiKey never reach the result object, an exception
# message or the log unredacted (Redact-Secret).
#
# Logging is to the machine install.log ONLY (never the console) for the whole run: the
# MDM stores the command's stdout where tenant admins can read it. The key itself is never
# logged, not even redacted.
# ---------------------------------------------------------------------------
function Invoke-SentinelFleetEnroll {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$EnrollmentKey,
        [string]$Endpoint,
        [string]$MachineHome,
        [switch]$Force,
        [AllowNull()]$IsElevated = $null
    )
    $prevLogFileOnly = $script:SentinelLogFileOnly
    $script:SentinelLogFileOnly = $true
    try {
        Invoke-SentinelFleetEnrollCore @PSBoundParameters
    } finally {
        $script:SentinelLogFileOnly = $prevLogFileOnly
    }
}

# The body of Invoke-SentinelFleetEnroll (above), which wraps it in file-only logging.
function Invoke-SentinelFleetEnrollCore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$EnrollmentKey,
        [string]$Endpoint,
        # The one machine root the shim reads (sentinel-shim.ps1 $machineHome). No environment
        # variable selects it; tests pass -MachineHome.
        [string]$MachineHome = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'RunTrust'),
        [switch]$Force,
        # Test seam. $null -> the real WindowsPrincipal probe.
        [AllowNull()]$IsElevated = $null
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    function New-FleetError([string]$Message, [int]$Code) {
        $ex = New-Object System.Exception $Message
        $ex.Data['SentinelExitCode'] = $Code
        return $ex
    }
    # A field of a hashtable (Read-SentinelConfig, a mock) or a pscustomobject (a real
    # Invoke-RestMethod response), $null when absent. StrictMode-safe.
    function Get-Field($Object, [string]$Name) {
        if ($null -eq $Object) { return $null }
        if ($Object -is [System.Collections.IDictionary]) {
            if ($Object.Contains($Name)) { return $Object[$Name] }
            return $null
        }
        if (@($Object.PSObject.Properties.Name) -contains $Name) { return $Object.$Name }
        return $null
    }

    $binDir  = Join-Path $MachineHome 'bin'
    $logDir  = Join-Path $MachineHome 'logs'
    $logFile = Join-Path $logDir 'install.log'
    $devicePath = Join-Path $MachineHome 'device.json'
    $managedPath = Join-Path $MachineHome 'managed.json'

    $hookName   = 'sentinel-cc-hook-win-x64.exe'
    $daemonName = 'sentinel-cc-daemon-win-x64.exe'
    $statusName = 'sentinel-status-win-x64.exe'
    $trayName   = 'sentinel-tray-win-x64.exe'
    $daemonExe  = Join-Path $binDir $daemonName

    # ----- 0. Refusals BEFORE any write -----
    if (-not (Test-PSVersionSupported -Version $PSVersionTable.PSVersion)) {
        throw (New-FleetError "PowerShell 5.1+ required (found $($PSVersionTable.PSVersion))." 2)
    }
    if ([string]::IsNullOrWhiteSpace($EnrollmentKey)) {
        throw (New-FleetError 'no enrollment key given — pass it on stdin or in a file' 2)
    }
    $redKey = Redact-Secret $EnrollmentKey
    try { $Endpoint = Test-SentinelEndpoint -Endpoint $Endpoint }
    catch { throw (New-FleetError "the endpoint is not a usable address: $($_.Exception.Message)" 2) }

    $elevated = $IsElevated
    if ($null -eq $elevated) {
        # Test seam, deliberately ONE-WAY: the env var can only force the RESTRICTIVE answer,
        # so it can never let a non-elevated caller write the machine tree. There is no
        # env var that claims elevation.
        if ($env:RUNTRUST_TEST_FORCE_UNELEVATED -eq '1') {
            $elevated = $false
        } else {
            try {
                $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                    [Security.Principal.WindowsBuiltInRole]::Administrator)
            } catch { $elevated = $false }
        }
    }
    if (-not $elevated) {
        throw (New-FleetError "unattended enrollment writes $MachineHome and requires an elevated (Administrator or SYSTEM) context" 3)
    }

    # ----- 1. Machine root: refuse a squat, create fresh, harden before any network -----
    # Nothing is logged to a file until the tree is trusted: a refused root gets no write.
    $refusal = Get-SentinelMachinePathRefusal -Path $MachineHome
    if ($refusal) {
        $m = "refusing machine root ${MachineHome}: it $refusal. Remove it (or fix its owner) as an administrator and re-run."
        Write-InstallLog -Message $m -Level ERROR
        throw (New-FleetError $m 3)
    }
    if (-not (Test-Path -LiteralPath $MachineHome)) {
        # Created WITH its protected allowlist DACL in one call: no moment where the
        # inherited %ProgramData% ACEs would let a local user plant a file in it.
        New-SentinelMachineDirectory -Path $MachineHome
        $refusal = Get-SentinelMachinePathRefusal -Path $MachineHome -ReparseOnly
        if ($refusal) {
            $m = "refusing machine root ${MachineHome}: it $refusal."
            Write-InstallLog -Message $m -Level ERROR
            throw (New-FleetError $m 3)
        }
    }
    if (-not (Set-RestrictiveMachineAcl -Path $MachineHome)) {
        $m = "machine credential hardening failed for $MachineHome (needs SYSTEM or an elevated Administrator); nothing was enrolled"
        Write-InstallLog -Message $m -Level ERROR
        throw (New-FleetError $m 3)
    }
    foreach ($d in @($binDir, $logDir)) {
        $refusal = Get-SentinelMachinePathRefusal -Path $d -ReparseOnly
        if ($refusal) {
            $m = "refusing machine directory ${d}: it $refusal."
            Write-InstallLog -Message $m -Level ERROR
            throw (New-FleetError $m 3)
        }
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        # Re-owned and re-ACLed every run, so a pre-existing subdirectory keeps no foreign ACE.
        if (-not (Set-RestrictiveMachineAcl -Path $d)) {
            $m = "machine credential hardening failed for $d; nothing was enrolled"
            Write-InstallLog -Message $m -Level ERROR
            throw (New-FleetError $m 3)
        }
    }
    Write-InstallLog -Message "Fleet preflight OK. machineHome=$MachineHome endpoint=$Endpoint" -Level INFO -LogFile $logFile

    # Publishes device.json and hardens it; on a hardening failure deletes it, so no
    # unprotected credential remains, and fails closed.
    $publishDevice = {
        param([hashtable]$Values)
        Write-SentinelMachineDeviceJson -Path $devicePath -Values $Values
        if (-not (Set-RestrictiveMachineAcl -Path $devicePath -LogFile $logFile)) {
            Remove-Item -LiteralPath $devicePath -Force -ErrorAction SilentlyContinue
            $m = "machine credential hardening failed for $devicePath; the file was removed"
            Write-InstallLog -Message $m -Level ERROR -LogFile $logFile
            throw (New-FleetError $m 3)
        }
    }

    # Publishes managed.json and hardens it the same way; on a hardening failure deletes it
    # and fails closed (the next run publishes it again from the trusted device.json).
    $publishMarker = {
        param([string]$TenantId, [string]$InstallationId)
        Write-SentinelManagedMarker -Path $managedPath -TenantId $TenantId -InstallationId $InstallationId
        if (-not (Set-RestrictiveMachineAcl -Path $managedPath -LogFile $logFile)) {
            Remove-Item -LiteralPath $managedPath -Force -ErrorAction SilentlyContinue
            $m = "machine marker hardening failed for $managedPath; the file was removed"
            Write-InstallLog -Message $m -Level ERROR -LogFile $logFile
            throw (New-FleetError $m 3)
        }
        Write-InstallLog -Message "Published managed.json (tenantId=$TenantId installationId=$InstallationId)" -Level INFO -LogFile $logFile
    }

    # ----- 2. Trust an existing device.json only when SYSTEM/Administrators own it -----
    # A local user could have planted one (an attacker endpoint, a valid-looking JWT) before
    # the root was hardened; it would otherwise be propagated to every user. An untrusted
    # file is removed (the link itself, never written through — the device-identity salt
    # fallback below would otherwise write into it) and treated as absent: a device with no
    # trusted managed.json then enrolls afresh, and a previously enrolled one stops at the
    # gate (exit 8).
    if (Test-Path -LiteralPath $devicePath) {
        if (-not (Test-SentinelTrustedOwner -Path $devicePath)) {
            Write-InstallLog -Message "device.json at $devicePath is not owned by SYSTEM or Administrators; removing it and treating it as absent" -Level WARN -LogFile $logFile
            Remove-Item -LiteralPath $devicePath -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $devicePath) {
                $m = "could not remove the untrusted device.json at $devicePath"
                Write-InstallLog -Message $m -Level ERROR -LogFile $logFile
                throw (New-FleetError $m 3)
            }
        }
    }

    # ----- 2b. The managed marker: trusted, or removed; published when it is missing -----
    # The same rule as device.json: a marker a local user owns may have been planted, so it
    # is removed and treated as absent. A trusted device.json holding an apiKey with no
    # marker gets one now, usable or not (its credential may be revoked or expired: the shim
    # then denies instead of allowing), so a device enrolled before the marker shipped is
    # managed from its next run, including a run on its way to a refusal.
    if (Test-Path -LiteralPath $managedPath) {
        if (-not (Test-SentinelTrustedOwner -Path $managedPath)) {
            Write-InstallLog -Message "managed.json at $managedPath is not owned by SYSTEM or Administrators; removing it" -Level WARN -LogFile $logFile
            Remove-Item -LiteralPath $managedPath -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $managedPath) {
                $m = "could not remove the untrusted managed.json at $managedPath"
                Write-InstallLog -Message $m -Level ERROR -LogFile $logFile
                throw (New-FleetError $m 3)
            }
        }
    }
    $trustedDevice = Read-SentinelConfig -ConfigPath $devicePath
    if (-not [string]::IsNullOrWhiteSpace([string](Get-Field $trustedDevice 'apiKey')) -and
        -not (Test-Path -LiteralPath $managedPath)) {
        & $publishMarker ([string](Get-Field $trustedDevice 'tenantId')) ([string](Get-Field $trustedDevice 'installationId'))
    }

    $device = Get-SentinelDeviceId -ConfigPath $devicePath
    $deviceId = [string]$device.DeviceId
    $deviceHostname = [string]$device.DeviceHostname

    # ----- Binaries: download + verify ALL (no key needed), then place -----
    $names = @($hookName, $daemonName, $statusName, $trayName)
    $staged = @{}
    foreach ($n in $names) { $staged[$n] = (Join-Path $binDir ($n + '.download')) }
    $checksumPath = Join-Path $binDir 'checksums.txt'
    $allTemp = @($staged.Values) + @($checksumPath)
    # The release the placed binaries belong to (Sentinel-AI Shadow mode semantics, decision C):
    # bin\connector-release names it once a run has placed them. A set with no marker, an
    # untrusted one, or one naming another release was placed by an earlier release, and the
    # update path below re-downloads, verifies and places the whole set exactly as a first
    # install does, with no key use (scripts/install/mdm/jumpcloud/enroll-macos.sh RT_RELEASE is
    # the Mac's). It moves with the connector version (packages/cc-daemon/package.json).
    $connectorRelease = '2.0.1'
    $releaseMarker = Join-Path $binDir 'connector-release'
    # This module's own file: a staged checksums.txt that lists it is the evidence of the release.
    $modulePath = $PSCommandPath

    # Returns the verified manifest; throws 6 (unreachable) or 4 (download/checksum).
    $stageBinaries = {
        # Local to this block: the progress bar slows -OutFile downloads by an order of magnitude.
        $ProgressPreference = 'SilentlyContinue'
        # A leftover staging file (or a link planted in its place) is deleted, never written through.
        Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
        try {
            foreach ($n in $names) {
                Invoke-WebRequest -Uri "$Endpoint/downloads/$n" -OutFile $staged[$n] -UseBasicParsing -TimeoutSec 300 | Out-Null
            }
            Invoke-WebRequest -Uri "$Endpoint/downloads/checksums.txt" -OutFile $checksumPath -UseBasicParsing -TimeoutSec 300 | Out-Null
        } catch {
            Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
            $f = Get-SentinelHttpFailure -ErrorRecord $_
            if ($f.Unreachable) { throw (New-FleetError "could not reach ${Endpoint}: $($f.Message)" 6) }
            throw (New-FleetError "download from $Endpoint/downloads/ failed: $($f.Message)" 4)
        }
        $verified = @{}
        foreach ($line in (Get-Content -LiteralPath $checksumPath)) {
            $t = $line.Trim()
            if (-not $t) { continue }
            $parts = $t -split '\s+', 2
            if ($parts.Count -eq 2) { $verified[$parts[1].TrimStart('*').Trim()] = $parts[0].Trim().ToLowerInvariant() }
        }
        foreach ($n in $names) {
            if (-not $verified.ContainsKey($n)) {
                Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
                throw (New-FleetError "checksum manifest has no entry for $n; aborting before redeeming the key" 4)
            }
            $actual = (Get-FileHash -LiteralPath $staged[$n] -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $verified[$n]) {
                Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
                throw (New-FleetError "checksum MISMATCH for $n; aborting before redeeming the key" 4)
            }
        }
        Write-InstallLog -Message "Downloaded and verified binaries from $Endpoint/downloads/" -Level INFO -LogFile $logFile
        return $verified
    }

    $placeBinaries = {
        param([hashtable]$Verified)
        # Binaries an earlier placement moved aside while they ran (below) go once nothing runs them.
        Get-ChildItem -LiteralPath $binDir -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and $_.Name -like '*.replaced' } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        foreach ($n in $names) {
            $dest = Join-Path $binDir $n
            try {
                Move-Item -LiteralPath $staged[$n] -Destination $dest -Force -ErrorAction Stop
            } catch {
                $moveError = $_.Exception.Message
                # A per-user daemon may be running from this bin\ (it is device.json's
                # daemonPath). An identical, SYSTEM/Administrators-owned file in place is fine.
                $same = $false
                try {
                    $same = ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -eq $Verified[$n]) -and
                            (Test-SentinelTrustedOwner -Path $dest)
                } catch { $same = $false }
                # Another release's file in use (the update path, decision C): a running
                # executable cannot be replaced or deleted, but it can be renamed, so it is moved
                # aside and the verified file placed under its name; what runs keeps running,
                # and the next start runs the new file. Anything else is a failure.
                $placed = $false
                if (-not $same -and (Test-Path -LiteralPath $dest -PathType Leaf)) {
                    $aside = Join-Path $binDir ($n + '.' + [guid]::NewGuid().ToString('N') + '.replaced')
                    try {
                        [System.IO.File]::Move($dest, $aside)
                        try {
                            Move-Item -LiteralPath $staged[$n] -Destination $dest -ErrorAction Stop
                            $placed = $true
                        } catch {
                            try { [System.IO.File]::Move($aside, $dest) } catch { }
                        }
                        if ($placed) {
                            Write-InstallLog -Message "$n was in use; the running copy was moved aside and the verified file placed" -Level INFO -LogFile $logFile
                            Remove-Item -LiteralPath $aside -Force -ErrorAction SilentlyContinue
                        }
                    } catch { $placed = $false }
                }
                if (-not $placed) { Remove-Item -LiteralPath $staged[$n] -Force -ErrorAction SilentlyContinue }
                if (-not $same -and -not $placed) {
                    Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
                    throw (New-FleetError "could not place $n in $binDir (in use?): $moveError" 4)
                }
            }
        }
        Remove-Item -LiteralPath $checksumPath -Force -ErrorAction SilentlyContinue
        Write-InstallLog -Message "Verified binaries placed in $binDir" -Level INFO -LogFile $logFile
    }

    # Records the release of the binaries just placed: bin\connector-release, the whole
    # document to a fresh temp file published with Move-Item, hardened like device.json. A
    # failure is exit 4: the binaries are placed, and the next run places them again without a
    # key use. Only with evidence that they are this module's release (the security review's note
    # 8): the checksums.txt they were verified against ($Manifest) lists this very module, whose
    # text names $connectorRelease. Without it (binaries of an earlier release still staged, or a
    # mixed staging) nothing is recorded, the run's outcome is unchanged, and the next run tries
    # again.
    $publishRelease = {
        param([hashtable]$Manifest)
        $proof = $false
        try {
            $want = if ($null -ne $Manifest -and $Manifest.ContainsKey('SentinelCore.psm1')) { [string]$Manifest['SentinelCore.psm1'] } else { '' }
            $got = (Get-FileHash -LiteralPath $modulePath -Algorithm SHA256).Hash.ToLowerInvariant()
            $proof = [bool]$want -and ($got -ceq $want)
        } catch { $proof = $false }
        if (-not $proof) {
            Write-InstallLog -Message "the binaries are placed, but the checksums.txt they were verified against does not list this module (release $connectorRelease), so their release is not recorded; the next run tries again" -Level WARN -LogFile $logFile
            return
        }
        $tmp = Join-Path $binDir ('.connector-release.' + [guid]::NewGuid().ToString('N') + '.tmp')
        try {
            $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($connectorRelease + "`n")
            $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
            if (-not (Set-RestrictiveMachineAcl -Path $tmp -LogFile $logFile)) { throw 'hardening failed' }
            Move-Item -LiteralPath $tmp -Destination $releaseMarker -Force -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            throw (New-FleetError "the binaries are placed, but their release could not be recorded in ${binDir}: $($_.Exception.Message); the next run places them again without using a key" 4)
        }
        Write-InstallLog -Message "binaries of release $connectorRelease recorded in $releaseMarker" -Level INFO -LogFile $logFile
    }

    # The release the marker names, or '' when it is absent, untrusted or unreadable.
    $placedRelease = {
        try {
            if (-not (Test-Path -LiteralPath $releaseMarker -PathType Leaf)) { return '' }
            if (-not (Test-SentinelTrustedOwner -Path $releaseMarker)) { return '' }
            if ((Get-Item -LiteralPath $releaseMarker).Length -gt 64) { return '' }
            return ([System.IO.File]::ReadAllText($releaseMarker)).Trim()
        } catch { return '' }
    }

    # The early-return paths keep the installed binaries, so they check them first: an exe
    # not owned by SYSTEM/Administrators (its owner could rewrite it, and every user runs
    # it) is removed, and an exe that is MISSING is simply absent; either way the set is
    # re-downloaded, verified and re-placed. So is a set another release placed (the marker
    # absent, untrusted or naming another release): the update path of an enrolled Windows
    # device (decision C). No enrollment key is used.
    $repairUntrustedBinaries = {
        $missing = @($names | Where-Object { -not (Test-Path -LiteralPath (Join-Path $binDir $_)) })
        $untrusted = @($names | Where-Object {
            $p = Join-Path $binDir $_
            (Test-Path -LiteralPath $p) -and -not (Test-SentinelTrustedOwner -Path $p)
        })
        $placed = [string](& $placedRelease)
        $stale = ($placed -cne $connectorRelease)
        if ($untrusted.Count -eq 0 -and $missing.Count -eq 0 -and -not $stale) { return }
        if ($missing.Count -gt 0) {
            Write-InstallLog -Message "machine binaries missing from ${binDir}: $($missing -join ', '); re-staging them from verified downloads" -Level WARN -LogFile $logFile
        }
        if ($untrusted.Count -gt 0) {
            Write-InstallLog -Message "machine binaries not owned by SYSTEM or Administrators in ${binDir}: $($untrusted -join ', '); replacing them with verified downloads" -Level WARN -LogFile $logFile
        }
        if ($stale -and $missing.Count -eq 0 -and $untrusted.Count -eq 0) {
            $was = if ($placed) { "release $placed" } else { 'an earlier release' }
            Write-InstallLog -Message "machine binaries in $binDir are $was; updating them to release $connectorRelease from verified downloads" -Level INFO -LogFile $logFile
        }
        foreach ($n in $untrusted) { Remove-Item -LiteralPath (Join-Path $binDir $n) -Force -ErrorAction SilentlyContinue }
        $v = & $stageBinaries
        & $placeBinaries $v
        & $publishRelease $v
    }

    # Stores the posture a response carries in the machine's posture.json (decision A): verified
    # for the credential just published, by compare-and-set on issuedAt, hardened like
    # device.json. Never fatal: a posture that does not verify, an empty keyring or a failed
    # write stores nothing, and the run is exactly as before.
    $storeMachinePosture = {
        param($Response, [string]$Tenant, [string]$Installation, [string]$BoundEndpoint)
        $p = [string](Get-Field $Response 'posture')
        if (-not $p) { return }
        $secure = { param($f) if (-not (Set-RestrictiveMachineAcl -Path $f -LogFile $logFile)) { throw 'posture hardening failed' } }
        if (Save-VerifiedPosture $MachineHome $p $Tenant $Installation $BoundEndpoint $secure) {
            Write-InstallLog -Message "stored the tenant posture in $(Join-Path $MachineHome 'posture.json')" -Level INFO -LogFile $logFile
        } else {
            Write-InstallLog -Message 'the response''s posture was not stored (no key of this build verifies it for this device, or a newer one is stored); nothing changed' -Level INFO -LogFile $logFile
        }
    }

    # The managed-settings drop-in enables the plugin for every local user without a per-user
    # /plugin install. It is never on the critical path to the credential: the writer does
    # not throw, and a refusal (an operator or another tool owns 50-runtrust.json)
    # leaves the credential in place. Returns the writer's result - 'created', 'unchanged',
    # 'merged' or 'refused' (a writer that throws counts as 'refused') - which the result
    # object carries as ManagedSettings and the entry point maps to exit 7 when 'refused'.
    $writeDropIn = {
        $dropIn = $null
        try { $dropIn = Write-ManagedSettingsDropIn -LogFile $logFile }
        catch {
            $dropIn = 'refused'
            Write-InstallLog -Message "managed-settings drop-in failed: $($_.Exception.Message)" -Level WARN -LogFile $logFile
        }
        if (@('created', 'unchanged', 'merged') -notcontains $dropIn) { $dropIn = 'refused' }
        if ($dropIn -eq 'refused') {
            Write-InstallLog -Message 'the managed-settings drop-in was not written; enable the plugin per user or add the two RunTrust keys by hand.' -Level WARN -LogFile $logFile
        }
        return $dropIn
    }

    # ----- 3. Idempotency (D9: the MDM command repeats) -----
    $existing = Read-SentinelConfig -ConfigPath $devicePath
    $existingKey = [string](Get-Field $existing 'apiKey')
    $existingTenant = [string](Get-Field $existing 'tenantId')
    $existingInstallation = [string](Get-Field $existing 'installationId')
    # The lineage this machine credential refreshes on: device.json's own ('machine', or
    # 'machine-<guid>' after a lost adoption), never a literal.
    $existingLineage = [string](Get-Field $existing 'lineageId')
    if (-not $existingLineage) { $existingLineage = 'machine' }
    # The machine token lives at the gateway that minted it; refresh there.
    $existingEndpoint = $Endpoint
    $storedEndpoint = [string](Get-Field $existing 'endpoint')
    if ($storedEndpoint) {
        try { $existingEndpoint = Test-SentinelEndpoint -Endpoint $storedEndpoint } catch { $existingEndpoint = $Endpoint }
    }
    # PREVIOUSLY ENROLLED: a trusted managed.json, or a trusted device.json holding an apiKey
    # (both were trust-checked above; an untrusted one is gone). A device.json holding only
    # deviceSalt is not enrollment: Get-SentinelDeviceId writes that before any key is
    # redeemed. Deliberately not the shim's MANAGED (the marker only): the installer must not
    # spend a key on a device that holds a credential, and the shim must not lock out a
    # device no marker covers; the marker published above for a credential with none closes
    # the gap.
    $previouslyEnrolled = (Test-Path -LiteralPath $managedPath) -or (-not [string]::IsNullOrWhiteSpace($existingKey))
    if (-not $existingInstallation) {
        $existingInstallation = [string](Get-Field (Read-SentinelConfig -ConfigPath $managedPath) 'installationId')
    }
    $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    # Test-SentinelCredentialValid answers "exp - Now > 24h". Shifting Now forward by six days
    # turns the same decode into "more than seven days left"; shifting it back by one day
    # turns it into "not expired" - a token with hours left still refreshes, instead of
    # stopping at exit 8 while holding a working credential.
    $moreThanSevenDays = Test-SentinelCredentialValid -ApiKey $existingKey -NowMs ($nowMs + (6L * 86400000L))
    $stillValid = Test-SentinelCredentialValid -ApiKey $existingKey -NowMs ($nowMs - 86400000L)

    if ($moreThanSevenDays -and -not $Force) {
        & $repairUntrustedBinaries
        # Asks the server nothing: a credential revoked since the last refresh is still
        # reported 'already-enrolled' here, and this result claims nothing about a revoke.
        Write-InstallLog -Message 'device.json holds a machine credential with more than 7 days left; nothing to do (the enrollment key was not used, and the server was not asked).' -Level INFO -LogFile $logFile
        # Idempotent: a repeating MDM run repairs a missing 50-runtrust.json (e.g. Claude
        # Code installed after enrollment). 'unchanged' on every later run.
        $managedSettings = & $writeDropIn
        return [pscustomobject]@{
            Result = 'already-enrolled'; ManagedSettings = $managedSettings; Endpoint = $existingEndpoint; TenantId = $existingTenant
            InstallationId = $existingInstallation; DevicePath = $devicePath; LogFile = $logFile
        }
    }

    if ($stillValid -and -not $Force) {
        # ----- 3b. Machine-lineage refresh (adoption on the first run, rotation after) -----
        # One POST per attempt, at most three: the lineage, ONE retry after a 409
        # refresh-conflict with device.json re-read, and ONE adoption under a fresh
        # machine-<guid> lineage when that retry answers 409 again (the token is still valid,
        # so the lineage's adoption response was lost). No response, a 5xx or a 429 is exit 6
        # and changes nothing; a 401 on the retry or on the fresh adoption is exit 6 too, since
        # the winning run's write may still land and the next run decides. Anything else -
        # 401 on the first attempt, 409 lineage-limit, 400, a 200 with no token - falls to
        # the gate below: a previously enrolled device stops at exit 8, it never re-enrolls
        # by itself.
        $refreshKey = $existingKey
        $lineage = $existingLineage
        $refreshed = $null
        $refused = $false
        foreach ($attempt in 1, 2, 3) {
            try {
                $refreshed = Invoke-RestMethod -Method Post -Uri "$existingEndpoint/v1/install/refresh" `
                    -Body (@{ lineageId = $lineage } | ConvertTo-Json) -ContentType 'application/json' `
                    -Headers @{ Authorization = "Bearer $refreshKey" } -TimeoutSec 30
                break
            } catch {
                $f = Get-SentinelHttpFailure -ErrorRecord $_
                if ($f.Unreachable -or $f.Status -eq 429) {
                    throw (New-FleetError "could not complete the machine-lineage refresh at ${existingEndpoint} (HTTP $($f.Status) $($f.Error)); nothing changed, and the repeating command retries: $($f.Message)" 6)
                }
                if ($attempt -ge 2 -and $f.Status -eq 401) {
                    throw (New-FleetError "the machine-lineage refresh at $existingEndpoint was refused (401) after a refresh conflict; another run may have just rotated this credential, so nothing changed and the next run decides" 6)
                }
                if ($attempt -eq 1 -and $f.Status -eq 409 -and $f.Error -eq 'refresh-conflict') {
                    # Another run of the repeating command rotated the same lineage a moment ago.
                    # Its token, if it got written, is the one to present now.
                    Write-InstallLog -Message 'machine-lineage refresh hit 409 refresh-conflict; retrying once with device.json re-read.' -Level WARN -LogFile $logFile
                    $current = Read-SentinelConfig -ConfigPath $devicePath
                    $currentKey = [string](Get-Field $current 'apiKey')
                    if ($currentKey) { $refreshKey = $currentKey }
                    $currentLineage = [string](Get-Field $current 'lineageId')
                    if ($currentLineage) { $lineage = $currentLineage }
                    continue
                }
                if ($attempt -eq 2 -and $f.Status -eq 409 -and $f.Error -eq 'refresh-conflict') {
                    # Still a conflict with nothing newer written: the token is valid and this
                    # lineage's adoption response was lost. Adopt once under a fresh lineage.
                    $lineage = 'machine-' + [guid]::NewGuid().ToString('N')
                    Write-InstallLog -Message "machine-lineage refresh hit a second 409 refresh-conflict; adopting once under $lineage." -Level WARN -LogFile $logFile
                    continue
                }
                Write-InstallLog -Message "machine-lineage refresh refused by $existingEndpoint (HTTP $($f.Status) $($f.Error))" -Level WARN -LogFile $logFile
                $refused = $true
                break
            }
        }
        $newKey = [string](Get-Field $refreshed 'token')
        if (-not $refused -and -not $newKey) {
            Write-InstallLog -Message "machine-lineage refresh at $existingEndpoint returned no token" -Level WARN -LogFile $logFile
            $refused = $true
        }
        if (-not $refused) {
            & $publishDevice @{
                apiKey      = $newKey
                expiresAtMs = (Get-JwtExpiryMs -Token $newKey)
                daemonPath  = $daemonExe
                lineageId   = $lineage
                enrollment  = 'fleet'
            }
            Write-InstallLog -Message "machine-lineage refreshed (lineage $lineage). apiKey=$(Redact-Secret $newKey)" -Level INFO -LogFile $logFile
            & $storeMachinePosture $refreshed $existingTenant $existingInstallation $existingEndpoint
            & $repairUntrustedBinaries
            # A device enrolled before the drop-in shipped gets it on its next refresh.
            $managedSettings = & $writeDropIn
            return [pscustomobject]@{
                Result = 'refreshed'; ManagedSettings = $managedSettings; Endpoint = $existingEndpoint; TenantId = $existingTenant
                InstallationId = $existingInstallation; DevicePath = $devicePath; LogFile = $logFile
            }
        }
    }

    # ----- The gate: a previously enrolled device never re-enrolls by itself -----
    # Every path to re-enrollment converges here: an absent, corrupt or expired credential,
    # an untrusted device.json this run removed, a refused refresh, a 200 with no token. A
    # device that was enrolled before stops at exit 8: it spends no key use and writes no
    # credential. The way back is an operator's explicit -Force (RUNTRUST_FORCE_REENROLL=1 in
    # the JumpCloud template): a local act the server sees only as a valid key, which proves
    # nothing about who authorized it and does not revoke the installation it replaces.
    if ($previouslyEnrolled -and -not $Force) {
        $inst = if ($existingInstallation) { $existingInstallation } else { 'unknown' }
        $m = "this device was enrolled before (installation $inst) and its machine credential is revoked, expired, refused or unreadable; nothing was enrolled and no key use was spent. An operator must act: re-enroll it explicitly with RUNTRUST_FORCE_REENROLL=1 (installer -Force)."
        Write-InstallLog -Message $m -Level ERROR -LogFile $logFile
        throw (New-FleetError $m 8)
    }

    # ----- 4. Download + verify ALL before the key is redeemed -----
    if ($Force) { Write-InstallLog -Message '-Force specified; re-enrolling regardless of the existing credential.' -Level INFO -LogFile $logFile }
    $manifest = & $stageBinaries

    # ----- 5. Enroll -----
    Write-InstallLog -Message "Redeeming the enrollment key at $Endpoint/v1/fleet/enroll" -Level INFO -LogFile $logFile
    $body = @{
        enrollmentKey  = $EnrollmentKey
        deviceId       = $deviceId
        deviceHostname = $deviceHostname
        platform       = 'windows'
    }
    if ($env:RUNTRUST_MDM_SYSTEM_ID) { $body['mdm'] = @{ vendor = 'jumpcloud'; systemId = $env:RUNTRUST_MDM_SYSTEM_ID } }
    $enrolled = $null
    try {
        $enrolled = Invoke-RestMethod -Method Post -Uri "$Endpoint/v1/fleet/enroll" `
            -Body ($body | ConvertTo-Json) -ContentType 'application/json' -TimeoutSec 30
    } catch {
        Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
        $f = Get-SentinelHttpFailure -ErrorRecord $_
        if ($f.Unreachable) { throw (New-FleetError "could not reach ${Endpoint}: $($f.Message)" 6) }
        if ($f.Status -eq 429) {
            # The retry hint goes to the machine log only.
            $hint = if ($null -ne $f.RetryAfterMs) { "retryAfterMs=$($f.RetryAfterMs)" } else { 'retryAfterMs=unknown' }
            Write-InstallLog -Message "fleet enroll rate-limited by $Endpoint ($hint)" -Level WARN -LogFile $logFile -FileOnly
            throw (New-FleetError "rate-limited by $Endpoint — the repeating command will retry (see the machine install log)" 5)
        }
        # The gateway answers every rejection identically (401 invalid-enrollment-key) so a
        # caller cannot enumerate keys; say that, never the key itself.
        if ($f.Status -eq 401) {
            throw (New-FleetError "the enrollment key $redKey was not accepted by ${Endpoint} (unknown, expired, revoked or exhausted) — create a new key in the console" 5)
        }
        $detail = ("HTTP $($f.Status) $($f.Error)").TrimEnd()
        throw (New-FleetError "fleet enrollment failed at ${Endpoint}: $detail" 5)
    }
    $tenantId = [string](Get-Field $enrolled 'tenantId')
    $apiKey = [string](Get-Field $enrolled 'apiKey')
    if (-not $apiKey -or -not $tenantId) {
        Remove-Item -LiteralPath $allTemp -Force -ErrorAction SilentlyContinue
        throw (New-FleetError 'fleet enrollment returned an incomplete response' 5)
    }
    $resolvedEndpoint = $Endpoint
    $reported = [string](Get-Field $enrolled 'endpoint')
    if ($reported) {
        try { $resolvedEndpoint = Test-SentinelEndpoint -Endpoint $reported }
        catch {
            Write-InstallLog -Message "the service reports an unusable endpoint ('$reported'); binding to $Endpoint" -Level WARN -LogFile $logFile
        }
    }
    $installationId = [string](Get-Field $enrolled 'installationId')
    $expiresAtMs = Get-Field $enrolled 'expiresAtMs'
    $expiresOk = $false
    try { $expiresOk = ($null -ne $expiresAtMs -and [double]$expiresAtMs -gt 0) } catch { $expiresOk = $false }
    if (-not $expiresOk) { $expiresAtMs = Get-JwtExpiryMs -Token $apiKey }
    Write-InstallLog -Message "Enroll OK. tenantId=$tenantId installationId=$installationId apiKey=$(Redact-Secret $apiKey) endpoint=$resolvedEndpoint" -Level INFO -LogFile $logFile

    # ----- 6. Place the verified binaries (always re-placed after a redeem) -----
    # The key is already spent. A placement failure must not strand the paid-for credential:
    # publish device.json first (the next repeating run re-stages the binaries without a key
    # spend), then rethrow the placement error (exit 4).
    $placeError = $null
    try { & $placeBinaries $manifest }
    catch { $placeError = $_.Exception }

    # ----- 7. device.json (merge: an existing deviceSalt survives; atomic; hardened) -----
    & $publishDevice @{
        endpoint       = $resolvedEndpoint
        tenantId       = $tenantId
        apiKey         = $apiKey
        expiresAtMs    = $expiresAtMs
        installationId = $installationId
        deviceId       = $deviceId
        deviceHostname = $deviceHostname
        platform       = 'windows'
        daemonPath     = $daemonExe
        environment    = (Get-SentinelEnvironmentLabel -Endpoint $resolvedEndpoint)
        enrollment     = 'fleet'
        lineageId      = 'machine'
    }
    Write-InstallLog -Message "Wrote device.json (tenantId=$tenantId installationId=$installationId deviceId=$deviceId)" -Level INFO -LogFile $logFile
    # The marker follows device.json at once, before any later step can fail: from here the
    # shim treats the device as managed (a re-enrollment republishes it with the new ids).
    & $publishMarker $tenantId $installationId
    & $storeMachinePosture $enrolled $tenantId $installationId $resolvedEndpoint

    if ($placeError) {
        Write-InstallLog -Message "binary placement failed after the key was redeemed; device.json was published and the next run will re-stage the binaries without using a key: $($placeError.Message)" -Level WARN -LogFile $logFile
        throw $placeError
    }
    & $publishRelease $manifest

    # ----- 8. Managed-settings drop-in (a refusal keeps the credential; the entry point exits 7) -----
    $managedSettings = & $writeDropIn

    return [pscustomobject]@{
        Result = 'enrolled'; ManagedSettings = $managedSettings; Endpoint = $resolvedEndpoint; TenantId = $tenantId
        InstallationId = $installationId; DevicePath = $devicePath; LogFile = $logFile
    }
}

# ---------------------------------------------------------------------------
# Invoke-SentinelUnattended: sentinel-install.ps1 -Unattended's body, as a function so the
# exit mapping is testable (the script prints the lines and exits with ExitCode). Returns
# [pscustomobject]@{ ExitCode; Stdout; Stderr } - at most one line each, never the key and
# never the minted credential. JumpCloud stores per-device stdout where tenant admins can
# read it, so a failure writes only one redacted stderr line.
#   0  credential provisioned, binaries placed, managed settings written. Hook activation on
#      the device is NOT verified, and the line says so; a run that found more than 7 days
#      left asked the server nothing, so it claims nothing about a revoke.
#   7  credential provisioned, managed settings NOT written ('refused', or a writer that
#      threw). The credential stays; a later run with the drop-in writable exits 0.
#   1 unexpected; 2-6 and 8 from Invoke-SentinelFleetEnroll's SentinelExitCode.
# -MachineHome and -IsElevated are passed through for tests only (Invoke-SentinelFleetEnroll's
# own parameters); the script never passes them.
# ---------------------------------------------------------------------------
function Invoke-SentinelUnattended {
    [CmdletBinding()]
    param(
        [string]$EnrollmentKey,
        [string]$EnrollmentKeyFile,
        [switch]$EnrollmentKeyStdin,
        [string]$Endpoint,
        [switch]$Force,
        [string]$MachineHome,
        [AllowNull()]$IsElevated = $null
    )
    $keyForRedaction = $null
    $redact = {
        param([string]$Text)
        if ($keyForRedaction) { $Text = $Text.Replace([string]$keyForRedaction, '[redacted]') }
        if ($EnrollmentKey) { $Text = $Text.Replace([string]$EnrollmentKey, '[redacted]') }
        return [regex]::Replace($Text, 'ek[-_][A-Za-z0-9_-]+', '[redacted]')
    }
    try {
        $keyForRedaction = Resolve-SentinelEnrollmentKey -EnrollmentKey $EnrollmentKey `
            -EnrollmentKeyFile $EnrollmentKeyFile -FromStdin:$EnrollmentKeyStdin
        $enrollArgs = @{ EnrollmentKey = $keyForRedaction; Endpoint = $Endpoint; Force = $Force }
        if ($PSBoundParameters.ContainsKey('MachineHome')) { $enrollArgs['MachineHome'] = $MachineHome }
        if ($PSBoundParameters.ContainsKey('IsElevated')) { $enrollArgs['IsElevated'] = $IsElevated }
        $r = Invoke-SentinelFleetEnroll @enrollArgs
        $summary = "$($r.Result) - tenant $($r.TenantId), installation $($r.InstallationId), device credential at $($r.DevicePath)"
        if ($r.ManagedSettings -eq 'refused') {
            return [pscustomobject]@{
                ExitCode = 7; Stdout = $null
                Stderr = (& $redact "runtrust: credential provisioned ($summary) but the managed-settings drop-in was not written (exit 7); the credential stays, and a later run with the drop-in writable exits 0. Hook activation on this device was not verified.")
            }
        }
        return [pscustomobject]@{
            ExitCode = 0; Stderr = $null
            Stdout = (& $redact "runtrust: $summary; managed settings $($r.ManagedSettings). Hook activation on this device was not verified.")
        }
    } catch {
        $code = $null
        try { $code = $_.Exception.Data['SentinelExitCode'] } catch { $code = $null }
        $exitCode = if ($null -ne $code) { [int]$code } else { 1 }
        $msg = [string]$_.Exception.Message
        if ($null -eq $code) { $msg = "unexpected error ($($_.Exception.GetType().Name)): $msg" }
        return [pscustomobject]@{
            ExitCode = $exitCode; Stdout = $null
            Stderr = (& $redact "runtrust: unattended enrollment failed (exit $exitCode): $msg")
        }
    }
}

function Invoke-SentinelSetup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstallToken,
        # No default (decision 15: no endpoint, no setup). The console's Install page
        # renders the command with -Endpoint <its own origin>; Test-SentinelEndpoint
        # refuses an empty or unusable value before the first write.
        [string]$Endpoint,
        [string]$SentinelHome = (Join-Path $env:USERPROFILE '.sentinel'),
        # Re-exchange the install token even when the existing config already
        # holds a live daemon credential (the reinstall heuristic otherwise skips).
        [switch]$Force
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $binDir  = Join-Path $SentinelHome 'bin'
    $logDir  = Join-Path $SentinelHome 'logs'
    $logFile = Join-Path $logDir 'install.log'
    $redToken = Redact-Secret $InstallToken

    $hookName   = 'sentinel-cc-hook-win-x64.exe'
    $daemonName = 'sentinel-cc-daemon-win-x64.exe'
    $statusName = 'sentinel-status-win-x64.exe'
    $trayName   = 'sentinel-tray-win-x64.exe'

    # No endpoint, no setup (decision 15): refused before the try block, so nothing is
    # written — the catch below logs to install.log, which would create the home dir.
    $Endpoint = Test-SentinelEndpoint -Endpoint $Endpoint

    try {
        # ----- 1. Preflight -------------------------------------------------
        if (-not (Test-PSVersionSupported -Version $PSVersionTable.PSVersion)) {
            throw "PowerShell 5.1+ required (found $($PSVersionTable.PSVersion))."
        }
        foreach ($d in @($SentinelHome, $binDir, $logDir)) {
            if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        }
        Write-InstallLog -Message "Preflight OK. SentinelHome=$SentinelHome token=$redToken endpoint=$Endpoint" -Level INFO -LogFile $logFile
        Set-RestrictiveAcl -Path $SentinelHome -LogFile $logFile

        $configPath = Join-Path $SentinelHome 'config.json'

        # ----- 1b. Device identity (stable, operator-visible hostname) -------
        # Derived BEFORE the exchange so the device assertions can ride along in
        # the request body. The salt-fallback path persists `deviceSalt` into
        # config.json via the merge writer (never a wholesale overwrite).
        $device = Get-SentinelDeviceId -ConfigPath $configPath
        $deviceId = [string]$device.DeviceId
        $deviceHostname = [string]$device.DeviceHostname
        Write-InstallLog -Message "Device identity: deviceId=$deviceId hostname=$deviceHostname" -Level INFO -LogFile $logFile

        # ----- 1c. Reinstall liveness heuristic -----------------------------
        # If an existing config already holds a live daemon credential (decoded
        # exp > now+24h AND tenantId+installationId claims present), SKIP the
        # exchange — UNLESS -Force was passed. No signature verification: the
        # installer has no signing secret, this is a liveness/continuity check.
        $existingConfig = Read-SentinelConfig -ConfigPath $configPath
        $existingApiKey = if ($existingConfig.ContainsKey('apiKey')) { [string]$existingConfig['apiKey'] } else { $null }
        $credentialLive = Test-SentinelCredentialValid -ApiKey $existingApiKey
        $skipExchange = ($credentialLive -and -not $Force)
        $exchangedPosture = ''

        if ($skipExchange) {
            Write-InstallLog -Message "Existing credential is live (exp > now+24h, claims present); skipping exchange (pass -Force to re-exchange)." -Level INFO -LogFile $logFile
            # Fix 5: when an install token was explicitly supplied but exchange is
            # being skipped, surface that the supplied token was NOT used — on a
            # shared OS profile this would silently keep a different user's credential.
            if (-not [string]::IsNullOrWhiteSpace($InstallToken)) {
                $skipWarn = "WARNING: existing live Sentinel credential found; skipping exchange. The supplied install token was NOT used. Re-run with -Force to rebind this machine to the new token."
                Write-InstallLog -Message $skipWarn -Level WARN -LogFile $logFile
                Write-Warning $skipWarn
            }
            $existingEndpoint = if ($existingConfig.ContainsKey('endpoint') -and $existingConfig['endpoint']) { [string]$existingConfig['endpoint'] } else { $Endpoint }
            try {
                $resolvedEndpoint = Test-SentinelEndpoint -Endpoint $existingEndpoint
            } catch {
                throw "the existing config's endpoint '$existingEndpoint' is not a usable address ($($_.Exception.Message)); re-run with -Force and the command from your console's Install page"
            }
            $tenantId = if ($existingConfig.ContainsKey('tenantId')) { [string]$existingConfig['tenantId'] } else { '' }
            $apiKey   = $existingApiKey
            $installationId = if ($existingConfig.ContainsKey('installationId')) { [string]$existingConfig['installationId'] } else { '' }
            $redKey = Redact-Secret $apiKey
        } else {
            # ----- 2. Exchange install token --------------------------------
            if ($Force) {
                Write-InstallLog -Message "-Force specified; re-exchanging install token regardless of existing credential." -Level INFO -LogFile $logFile
            }
            Write-InstallLog -Message "Exchanging install token $redToken at $Endpoint/v1/install/exchange" -Level INFO -LogFile $logFile
            $exchanged = $null
            try {
                $body = @{
                    installToken   = $InstallToken
                    deviceId       = $deviceId
                    deviceHostname = $deviceHostname
                } | ConvertTo-Json
                $exchanged = Invoke-RestMethod -Method Post -Uri "$Endpoint/v1/install/exchange" -Body $body -ContentType 'application/json'
            } catch {
                # 401 is the one code with a known cause: the token is expired, already
                # used, or was issued by a different console (decision 3) — say so, and
                # name the endpoint it was tried at.
                $status = $null
                try { if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode } } catch { $status = $null }
                if ($status -eq 401) {
                    throw "the install token $redToken was not recognised by ${Endpoint}: expired, already used, or issued by a different RunTrust console — use the command from the console that issued it"
                }
                throw "Install-token exchange failed for token $redToken at ${Endpoint}: $($_.Exception.Message)"
            }
            if ($null -eq $exchanged -or -not $exchanged.apiKey -or -not $exchanged.tenantId) {
                throw "Install-token exchange returned an incomplete response for token $redToken."
            }
            # The response's endpoint is the gateway's own SENTINEL_PUBLIC_ENDPOINT: bound
            # when present, validated like -Endpoint, a difference said out loud (the bash
            # script does the same; decision 21). Absent or unusable, the already-validated
            # -Endpoint is bound — the single-use token is spent by now, so throwing here
            # would burn it (code review L1); the unusable value is warned about.
            $resolvedEndpoint = $Endpoint
            if (($exchanged.PSObject.Properties.Name -contains 'endpoint') -and $exchanged.endpoint) {
                $reported = [string]$exchanged.endpoint
                $reportedOk = $null
                try {
                    $reportedOk = Test-SentinelEndpoint -Endpoint $reported
                } catch {
                    $bindWarn = "the service at $Endpoint reports an endpoint that is not a usable address ('$reported': $($_.Exception.Message)); binding to -Endpoint $Endpoint instead"
                    Write-InstallLog -Message $bindWarn -Level WARN -LogFile $logFile
                    Write-Warning $bindWarn
                }
                if ($reportedOk) {
                    $resolvedEndpoint = $reportedOk
                    if ($resolvedEndpoint -ne $Endpoint) {
                        $bindWarn = "binding to $resolvedEndpoint (the address the service reports), not -Endpoint $Endpoint"
                        Write-InstallLog -Message $bindWarn -Level WARN -LogFile $logFile
                        Write-Warning $bindWarn
                    }
                }
            }
            $tenantId = [string]$exchanged.tenantId
            $apiKey   = [string]$exchanged.apiKey
            $installationId = if ($exchanged.PSObject.Properties.Name -contains 'installationId' -and $exchanged.installationId) { [string]$exchanged.installationId } else { '' }
            $expiresAtMs = $exchanged.expiresAtMs
            if ($exchanged -is [System.Collections.IDictionary]) {
                if ($exchanged.Contains('posture') -and $exchanged['posture']) { $exchangedPosture = [string]$exchanged['posture'] }
            } elseif (($exchanged.PSObject.Properties.Name -contains 'posture') -and $exchanged.posture) {
                $exchangedPosture = [string]$exchanged.posture
            }
            $redKey = Redact-Secret $apiKey
            Write-InstallLog -Message "Exchange OK. tenantId=$tenantId apiKey=$redKey endpoint=$resolvedEndpoint expiresAtMs=$expiresAtMs installationId=$installationId" -Level INFO -LogFile $logFile
        }

        # ----- 3. Download + checksum-verify --------------------------------
        $hookDownload   = Join-Path $binDir ($hookName + '.download')
        $daemonDownload = Join-Path $binDir ($daemonName + '.download')
        $statusDownload = Join-Path $binDir ($statusName + '.download')
        $trayDownload   = Join-Path $binDir ($trayName + '.download')
        $checksumPath   = Join-Path $binDir 'checksums.txt'

        # All staged temp files — used for cleanup on any verification abort so a
        # partial download never lingers in $binDir.
        $allDownloads = @($hookDownload, $daemonDownload, $statusDownload, $trayDownload, $checksumPath)

        Write-InstallLog -Message "Downloading binaries + checksums from $Endpoint/downloads/" -Level INFO -LogFile $logFile
        Invoke-WebRequest -Uri "$Endpoint/downloads/$hookName"   -OutFile $hookDownload   -UseBasicParsing | Out-Null
        Invoke-WebRequest -Uri "$Endpoint/downloads/$daemonName" -OutFile $daemonDownload -UseBasicParsing | Out-Null
        Invoke-WebRequest -Uri "$Endpoint/downloads/$statusName" -OutFile $statusDownload -UseBasicParsing | Out-Null
        Invoke-WebRequest -Uri "$Endpoint/downloads/$trayName"   -OutFile $trayDownload   -UseBasicParsing | Out-Null
        Invoke-WebRequest -Uri "$Endpoint/downloads/checksums.txt" -OutFile $checksumPath -UseBasicParsing | Out-Null

        $manifest = @{}
        foreach ($line in (Get-Content $checksumPath)) {
            $t = $line.Trim()
            if (-not $t) { continue }
            # Format: "<sha256>  <filename>" (sha256sum style: two spaces, leading * optional)
            $parts = $t -split '\s+', 2
            if ($parts.Count -eq 2) {
                $fname = $parts[1].TrimStart('*').Trim()
                $manifest[$fname] = $parts[0].Trim().ToLowerInvariant()
            }
        }

        # Verify ALL FOUR staged exes against the manifest BEFORE any config is
        # written. A missing manifest entry OR a hash mismatch for ANY of them
        # aborts the install (and cleans up every partial download) so we never
        # place an unverified binary or write config off a tampered download.
        $verifyPairs = @(
            @{ File = $hookDownload;   Name = $hookName },
            @{ File = $daemonDownload; Name = $daemonName },
            @{ File = $statusDownload; Name = $statusName },
            @{ File = $trayDownload;   Name = $trayName }
        )
        foreach ($p in $verifyPairs) {
            if (-not $manifest.ContainsKey($p.Name)) {
                Remove-Item -Force $allDownloads -ErrorAction SilentlyContinue
                throw "Checksum manifest has no entry for $($p.Name); aborting before writing config."
            }
            $actual = (Get-FileHash -Path $p.File -Algorithm SHA256).Hash.ToLowerInvariant()
            $expected = $manifest[$p.Name]
            if ($actual -ne $expected) {
                Remove-Item -Force $allDownloads -ErrorAction SilentlyContinue
                throw "Checksum MISMATCH for $($p.Name) (expected $expected, got $actual); aborting before writing config."
            }
            Write-InstallLog -Message "Checksum OK for $($p.Name)" -Level INFO -LogFile $logFile
        }

        # All good — move into place.
        $hookExe   = Join-Path $binDir $hookName
        $daemonExe = Join-Path $binDir $daemonName
        $statusExe = Join-Path $binDir $statusName
        $trayExe   = Join-Path $binDir $trayName
        Move-Item -Path $hookDownload   -Destination $hookExe   -Force
        Move-Item -Path $daemonDownload -Destination $daemonExe -Force
        Move-Item -Path $statusDownload -Destination $statusExe -Force
        Move-Item -Path $trayDownload   -Destination $trayExe   -Force
        Write-InstallLog -Message "Verified binaries placed in $binDir" -Level INFO -LogFile $logFile
        Write-InstallLog -Message "Status + tray binaries verified + placed: $statusExe, $trayExe" -Level INFO -LogFile $logFile

        # ----- 4. Config (backup, then READ-MODIFY-WRITE merge) -------------
        # Merge (never blind-overwrite) so unknown keys survive — especially
        # `deviceSalt`, whose loss would rotate the device identity on the next
        # install. installationId/deviceId/deviceHostname are persisted too.
        if (Test-Path $configPath) {
            $bak = "$configPath.bak." + (Get-Date).ToString('yyyyMMddHHmmss')
            Copy-Item -Path $configPath -Destination $bak -Force
            Write-InstallLog -Message "Backed up existing config.json -> $(Split-Path -Leaf $bak)" -Level INFO -LogFile $logFile
        }
        $configValues = @{
            endpoint       = $resolvedEndpoint
            tenantId       = $tenantId
            apiKey         = $apiKey
            daemonPath     = $daemonExe
            # The environment label is the BOUND host's first DNS label (decision 14), so
            # config.json's endpoint and environment can never disagree (decision 21).
            environment    = (Get-SentinelEnvironmentLabel -Endpoint $resolvedEndpoint)
            installationId = $installationId
            deviceId       = $deviceId
            deviceHostname = $deviceHostname
        }
        [void](Save-SentinelConfig -ConfigPath $configPath -Values $configValues)
        Set-RestrictiveAcl -Path $configPath -LogFile $logFile
        Write-InstallLog -Message "Wrote config.json (apiKey=$redKey tenantId=$tenantId installationId=$installationId deviceId=$deviceId)" -Level INFO -LogFile $logFile

        # ----- 4b. The posture (decision A): the exchange's, verified for this credential -----
        # Never fatal: nothing stored is today's setup.
        if ($exchangedPosture) {
            if (Save-VerifiedPosture $SentinelHome $exchangedPosture $tenantId $installationId $resolvedEndpoint { param($f) Set-RestrictiveAcl -Path $f -LogFile $logFile }) {
                Write-InstallLog -Message "Stored the tenant posture in $(Join-Path $SentinelHome 'posture.json')" -Level INFO -LogFile $logFile
            } else {
                Write-InstallLog -Message 'The exchange response''s posture was not stored (no key of this build verifies it for this device, or a newer one is stored); nothing changed' -Level INFO -LogFile $logFile
            }
        }

        # ----- 5. Wire cc-hook into Claude Code -----------------------------
        # OMITTED in Invoke-SentinelSetup. The settings.json path is returned so
        # a caller (Install-SentinelDeprecated) can wire the hook afterward; the
        # first-decision probe drives the hook exe directly, so wiring order does
        # not affect the probe result.
        $settingsPath = Join-Path $env:USERPROFILE '.claude\settings.json'

        # ----- 5b. Register tray autostart (HKCU Run) -----------------------
        # Best-effort: registers the tray to start on user login. The tray exe
        # is already verified + placed and config is written, so it exists.
        # Internal try/catch keeps autostart failure from failing the install.
        Set-TrayAutostart -TrayExePath $trayExe -LogFile $logFile

        # ----- 5c. Launch tray immediately (best-effort) --------------------
        # Fire-and-forget so the user sees the RunTrust status icon in the
        # system tray right now, without waiting for the next login.
        # Capture the bool return so the final console line is ACCURATE: if the
        # tray actually launched we say so; if it was skipped (exe missing or
        # Start-Process threw) we say autostart-only instead of falsely claiming
        # the icon is already visible.
        $trayLaunched = Start-TrayHelper -TrayExePath $trayExe -LogFile $logFile

        # ----- 6. Health checks ---------------------------------------------
        Write-InstallLog -Message "Health: GET $resolvedEndpoint/ui/login" -Level INFO -LogFile $logFile
        try {
            $loginResp = Invoke-WebRequest -Uri "$resolvedEndpoint/ui/login" -UseBasicParsing -Method Get
            if ($loginResp.StatusCode -ne 200) {
                Write-InstallLog -Message "ui/login returned $($loginResp.StatusCode) (expected 200)" -Level WARN -LogFile $logFile
            } else {
                Write-InstallLog -Message "Reachability OK (ui/login 200)" -Level INFO -LogFile $logFile
            }
        } catch {
            throw "Reachability probe failed (GET $resolvedEndpoint/ui/login): $($_.Exception.Message)"
        }

        Write-InstallLog -Message "Health: GET $resolvedEndpoint/v1/audit/recent?tenant_id=$tenantId (Bearer $redKey)" -Level INFO -LogFile $logFile
        try {
            $auditResp = Invoke-WebRequest -Uri "$resolvedEndpoint/v1/audit/recent?tenant_id=$tenantId" `
                -Headers @{ Authorization = "Bearer $apiKey" } -UseBasicParsing -Method Get
            $code = $auditResp.StatusCode
            if ($code -eq 200 -or $code -eq 503) {
                Write-InstallLog -Message "Credential check OK (audit/recent $code)" -Level INFO -LogFile $logFile
            } else {
                Write-InstallLog -Message "audit/recent returned unexpected $code" -Level WARN -LogFile $logFile
            }
        } catch {
            # 401 => bad daemon credential: fail loudly. Other codes (503) are acceptable.
            $status = $null
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if ($status -eq 401) {
                throw "Daemon credential rejected (audit/recent 401) for apiKey=$redKey — install aborted."
            } elseif ($status -eq 503) {
                Write-InstallLog -Message "Credential check OK (audit/recent 503 — audit DB absent, JWT accepted)" -Level INFO -LogFile $logFile
            } else {
                Write-InstallLog -Message "audit/recent probe error (status=$status): $($_.Exception.Message)" -Level WARN -LogFile $logFile
            }
        }

        # ----- 7. First decision probe (best-effort, structured result) -----
        # Authoritative confirmation is "a NEW audit row landed for this tenant
        # after we drove a tool call through the hook" — NOT the hook exit code
        # (the hook always exits 0, even when the daemon is unreachable).
        $probe = Invoke-FirstDecisionProbe -HookExePath $hookExe -SentinelHome $SentinelHome `
            -Endpoint $resolvedEndpoint -TenantId $tenantId -ApiKey $apiKey -LogFile $logFile
        # Be defensive: a (mocked) probe may return a bare value; coerce to shape.
        $firstDecisionConfirmed = $false
        $probeDetail = ''
        if ($probe -is [hashtable] -and $probe.ContainsKey('Confirmed')) {
            $firstDecisionConfirmed = [bool]$probe['Confirmed']
            $probeDetail = [string]$probe['Detail']
        } else {
            $probeDetail = [string]$probe
        }
        Write-InstallLog -Message "First-decision probe: confirmed=$firstDecisionConfirmed detail=$probeDetail" -Level INFO -LogFile $logFile

        # ----- 8. Final outcome (CONDITIONAL on first-decision confirmation) -
        # The install (config + hook wiring) is valid regardless — never roll
        # back here. But we MUST NOT report unqualified success when the first
        # decision was not confirmed (daemon/gateway may be unreachable).
        $decisionsUrl = "$resolvedEndpoint/ui/"
        if ($firstDecisionConfirmed) {
            Write-InstallLog -Message "Install complete; first decision confirmed. Decisions URL: $decisionsUrl (tenant $tenantId)" -Level INFO -LogFile $logFile
            Write-Host ""
            Write-Host "✓ Sentinel / RunTrust installed; first decision sent." -ForegroundColor Green
            Write-Host "  Tenant:    $tenantId"
            Write-Host "  Decisions: $decisionsUrl  (see $resolvedEndpoint/ui/ under tenant $tenantId)"
            if ($trayLaunched) {
                Write-Host "  Tray:      status helper started — look for the RunTrust icon in your system tray."
            } else {
                Write-Host "  Tray:      autostart configured; the RunTrust status icon will appear on next sign-in (immediate launch was skipped — see install.log)."
            }
            Write-Host ""
        } else {
            $warn = "Setup completed BUT the first decision was not confirmed ($probeDetail). " +
                    "Sentinel is configured (config is valid), but verify the " +
                    "daemon/gateway and re-run the probe; the tenant may show no first decision yet."
            Write-InstallLog -Message $warn -Level WARN -LogFile $logFile
            Write-Host ""
            Write-Host "============================================================" -ForegroundColor Yellow
            Write-Host " ⚠ WARNING: first decision NOT confirmed" -ForegroundColor Yellow
            Write-Host "------------------------------------------------------------" -ForegroundColor Yellow
            Write-Host " $warn" -ForegroundColor Yellow
            Write-Host "   Tenant:    $tenantId"
            Write-Host "   Decisions: $decisionsUrl"
            Write-Host "============================================================" -ForegroundColor Yellow
            Write-Host ""
            Write-Warning $warn
        }

        return [pscustomobject]@{
            Installed              = $true
            FirstDecisionConfirmed = $firstDecisionConfirmed
            FirstDecisionDetail    = $probeDetail
            Endpoint               = $resolvedEndpoint
            TenantId               = $tenantId
            ConfigPath             = $configPath
            HookExe                = $hookExe
            DaemonExe              = $daemonExe
            DecisionsUrl           = $decisionsUrl
            # ---- extended fields so the deprecated wrapper can wire the hook ----
            # SECURITY: the daemon credential ($apiKey) is deliberately NOT returned.
            # PowerShell writes a function's return object to stdout, so including the
            # JWT here would leak it into Claude Code output/transcripts. The probe
            # consumes $apiKey internally; no caller needs it.
            SettingsPath           = $settingsPath
            LogFile                = $logFile
            Probe                  = $probe
        }
    } catch {
        Write-InstallLog -Message "INSTALL FAILED: $($_.Exception.Message)" -Level ERROR -LogFile $logFile
        throw
    }
}

# ---------------------------------------------------------------------------
# Install-SentinelDeprecated: reproduce the ORIGINAL Install-Sentinel end-state
# (settings.json wired) on top of the section-5-less Invoke-SentinelSetup. This
# is behaviorally equivalent to the original: the first-decision probe drives
# the hook EXE directly via Invoke-HookExe (NOT through settings.json), so
# wiring the hook AFTER the probe changes no result.
# ---------------------------------------------------------------------------
function Install-SentinelDeprecated {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstallToken,
        # No default (decision 15) — Invoke-SentinelSetup refuses an empty endpoint.
        [string]$Endpoint,
        [string]$SentinelHome = (Join-Path $env:USERPROFILE '.sentinel'),
        [switch]$Force
    )
    $r = Invoke-SentinelSetup @PSBoundParameters
    Merge-ClaudeHook -SettingsPath $r.SettingsPath -HookExePath $r.HookExe -LogFile $r.LogFile
    return $r
}

# ---------------------------------------------------------------------------
# Get-SentinelStatus: the live connector status, sourced from the status exe
# (the single source of truth). Does NOT re-derive tenant/mode/reachability in
# PowerShell.
#
#   - status exe ABSENT  -> pre-setup object (State='not-setup').
#   - status exe PRESENT -> run `<exe> --json`, capture stdout, and check the
#                           shim NDJSON log for any `shim-delegate-failed` line.
#                           Returns State='setup' with the raw StatusJson and a
#                           ShimDegraded flag.
# Never throws.
# ---------------------------------------------------------------------------
function Get-SentinelStatus {
    [CmdletBinding()]
    param(
        [string]$SentinelHome = (Join-Path $env:USERPROFILE '.sentinel'),
        # Test seam: override the status exe path (mirrors the shim's -HookExe).
        [string]$StatusExe,
        # The machine root, fixed like the shim's; tests pass a temp one.
        [string]$MachineHome = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'RunTrust')
    )

    if (-not $StatusExe -or $StatusExe -eq '') {
        $StatusExe = Join-Path (Join-Path $SentinelHome 'bin') 'sentinel-status-win-x64.exe'
    }
    $statusExe = $StatusExe

    # Machine-bin fallback (fleet enrollment): an MDM install places the exes under the
    # MACHINE root, not %USERPROFILE%\.sentinel\bin, and the shim's per-user activation copies
    # only the config. The same fixed root as the shim (sentinel-shim.ps1 $machineHome) - no
    # environment variable selects it - and only an exe SYSTEM or Administrators own, in a
    # root they own: this runs inside the governed session, and any local user can create a
    # folder under C:\ProgramData. A user copy, when present, always wins.
    if (-not (Test-Path $statusExe)) {
        $machineStatusExe = Join-Path (Join-Path $MachineHome 'bin') (Split-Path -Leaf $statusExe)
        if ((Test-SentinelTrustedOwner -Path $MachineHome) -and (Test-SentinelTrustedOwner -Path $machineStatusExe)) {
            $statusExe = $machineStatusExe
        }
    }

    if (-not (Test-Path $statusExe)) {
        return [pscustomobject]@{
            State   = 'not-setup'
            Message = 'Sentinel plugin installed — run /sentinel:setup to provision the connector.'
        }
    }

    # The exe is the single source of truth. Capture STDOUT ONLY — the exe may
    # write diagnostics to stderr while emitting JSON on stdout, and merging the
    # streams (2>&1) would corrupt the JSON returned to /sentinel:status. Route
    # stderr to $null so only the JSON stdout is captured.
    $statusJson = ''
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    # In System32, never the project directory /sentinel:status runs in (connector#31): a
    # Bun-compiled binary loads .env / bunfig.toml from its cwd. Read from the OS. A relative
    # path is resolved first, against the caller's location.
    try { $statusExe = (Resolve-Path -LiteralPath $statusExe -ErrorAction Stop).ProviderPath } catch { }
    $pushed = $false
    try {
        Push-Location -LiteralPath ([Environment]::SystemDirectory)
        $pushed = $true
        $out = & $statusExe --json 2>$null
        $statusJson = (($out | Out-String).Trim())
    } catch {
        $statusJson = ''
    } finally {
        if ($pushed) { Pop-Location }
        $ErrorActionPreference = $prevPref
    }

    # Detect shim degradation from the shim NDJSON log (best-effort): a delegation failure,
    # or a managed device's shim-activation failure - the shim denied the call because this
    # user has no usable credential (a first-use copy or re-copy is not a failure).
    $shimDegraded = $false
    $shimLog = Join-Path (Join-Path $SentinelHome 'logs') 'sentinel-shim.ndjson'
    if (Test-Path $shimLog) {
        try {
            # Bound the read: only the recent shim-delegate-failed entries matter,
            # and the NDJSON log can grow unbounded. -Tail 200 caps memory/time.
            $shimLines = Get-Content -Path $shimLog -Tail 200 -ErrorAction SilentlyContinue
            foreach ($l in $shimLines) {
                if ($l -match 'shim-delegate-failed') { $shimDegraded = $true; break }
                if ($l -match '"event":"shim-activation"' -and
                    $l -notmatch '"reason":"(activated-from-machine-credential|recopied-stale-machine-credential)"') {
                    $shimDegraded = $true; break
                }
            }
        } catch {
            $shimDegraded = $false
        }
    }

    return [pscustomobject]@{
        State        = 'setup'
        StatusJson   = $statusJson
        ShimDegraded = $shimDegraded
    }
}

# ---------------------------------------------------------------------------
# Export everything. (Redact-Secret uses an unapproved verb deliberately — kept
# verbatim for compatibility with sentinel-install.ps1. Wildcard export plus a
# -DisableNameChecking import on the consumer side suppresses the warning.)
# ---------------------------------------------------------------------------
Export-ModuleMember -Function *
