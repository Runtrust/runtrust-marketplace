BeforeAll {
  # PS 5.1 Join-Path takes only Path + ChildPath; nest to build a 3-segment path.
  $script:Shim = Join-Path (Join-Path (Join-Path $PSScriptRoot '..') 'hooks') 'sentinel-shim.ps1'
}

Describe 'sentinel-shim activation predicate (decision 180 (1))' {
  It 'PRE-ACTIVATION: emits populated allow wire and exit 0 when nothing is installed (no config.json, no hook exe)' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-nohome-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $testHome | Out-Null
    # Real-process invocation (matches how Claude Code runs the hook; the shim
    # reads stdin via [Console]::In, which only exists for a real process).
    $out = '{"tool_name":"Read","tool_input":{}}' | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome
    $LASTEXITCODE | Should -Be 0
    ($out | Out-String) | Should -Match 'permissionDecision":"allow"'
    ($out | Out-String) | Should -Match 'Sentinel not configured - allowed.'
  }

  It 'ACTIVATED, hook exe missing: populated DENY + diagnostic + a hook-fail-closed spool row attributed to the tool_use_id' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-noexe-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force (Join-Path $testHome 'bin') | Out-Null
    Set-Content -Path (Join-Path $testHome 'config.json') -Value '{"tenantId":"tnt-ps"}' -NoNewline
    $out = '{"tool_name":"Read","tool_use_id":"toolu_ps01","tool_input":{}}' | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome
    $LASTEXITCODE | Should -Be 0
    ($out | Out-String) | Should -Match 'permissionDecision":"deny"'
    ($out | Out-String) | Should -Match 'shim-hook-exe-missing'
    ($out | Out-String) | Should -Match 'systemMessage'
    (Get-Content -Raw (Join-Path (Join-Path $testHome 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-exe-missing'
    $row = (Get-Content -Raw (Join-Path (Join-Path $testHome 'spool') 'unconditional-blocks.ndjson')) | ConvertFrom-Json
    $row.row.decisionKind | Should -BeExactly 'hook-fail-closed'
    $row.row.requestId | Should -BeExactly 'toolu_ps01'
    $row.row.tenantId | Should -BeExactly 'tnt-ps'
    $row.row.decision | Should -BeExactly 'block'
    $row.spool_id | Should -Match '^shim-'
  }

  It 'ACTIVATED, configuration missing (the hook exe is installed): populated DENY' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-nocfg-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force (Join-Path $testHome 'bin') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $testHome 'bin') 'sentinel-cc-hook-win-x64.exe'), 'x')
    $out = '{"tool_name":"Read","tool_input":{}}' | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome
    $LASTEXITCODE | Should -Be 0
    ($out | Out-String) | Should -Match 'permissionDecision":"deny"'
    ($out | Out-String) | Should -Match 'configuration-missing'
    $row = (Get-Content -Raw (Join-Path (Join-Path $testHome 'spool') 'unconditional-blocks.ndjson')) | ConvertFrom-Json
    $row.row.requestId | Should -Match '^synthetic-no-tool-use-id-'
    $row.row.tenantId | Should -BeExactly 'unknown'
  }

  It 'INDETERMINATE (the Sentinel home is a regular file): populated DENY; the same home as a directory is pre-activation' {
    $base = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-indet-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $base | Out-Null
    $sh = Join-Path $base '.sentinel'
    [System.IO.File]::WriteAllText($sh, 'x')
    $out = '{"tool_name":"Read","tool_input":{}}' | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $sh
    ($out | Out-String) | Should -Match 'permissionDecision":"deny"'
    ($out | Out-String) | Should -Match 'indeterminate'
    Remove-Item -Force $sh; New-Item -ItemType Directory -Force $sh | Out-Null
    $out = '{"tool_name":"Read","tool_input":{}}' | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $sh
    ($out | Out-String) | Should -Match 'Sentinel not configured - allowed.'
  }
}

Describe 'sentinel-shim delegation (exact relay)' {
  It 'relays the hook exe stdout EXACTLY (byte-for-byte line) and never mixes stderr' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-ok-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force (Join-Path $testHome 'bin') | Out-Null
    Set-Content -Path (Join-Path $testHome 'config.json') -Value '{"tenantId":"t"}' -NoNewline
    $stub = Join-Path (Join-Path $testHome 'bin') 'stub-hook.cmd'
    $expected = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"stub"}}'
    # PS 5.1: force ASCII (no BOM) so the .cmd parses correctly.
    Set-Content -Encoding ascii -Path $stub -Value @"
@echo off
echo log-line 1>&2
echo $expected
"@
    $outFile = Join-Path $testHome 'out.txt'; $errFile = Join-Path $testHome 'err.txt'
    $psi = '{"tool_name":"Read","tool_input":{}}'
    $psi | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome -HookExe $stub 1>$outFile 2>$errFile
    $LASTEXITCODE | Should -Be 0
    (Get-Content -Raw $outFile).Trim() | Should -BeExactly $expected
    (Get-Content -Raw $outFile) | Should -Not -Match 'log-line'
  }

  It 'relays non-ASCII (em-dash U+2014) in permissionDecisionReason without corruption (UTF-8 relay fidelity)' {
    # FIX 1 regression test: the shim forces $OutputEncoding and [Console]::OutputEncoding
    # to UTF-8 (no BOM) so a real hook exe that emits em-dash (U+2014) in its JSON survives
    # the PS 5.1 capture->string->Console::Out.Write round-trip intact.
    #
    # Harness note: PS 5.1's '>' redirection captures child stdout by decoding via the
    # PARENT's $OutputEncoding (not the child's), so 1>$outFile silently corrupts the
    # em-dash regardless of FIX 1. We therefore use System.Diagnostics.Process with
    # StandardOutputEncoding=UTF8 to capture the shim's raw bytes correctly -- this is
    # the only reliable in-harness approach. Production (Claude Code's Node reader) reads
    # the raw bytes directly, so the test accurately models the real consumer.
    $emDash = [char]0x2014
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-utf8-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force (Join-Path $testHome 'bin') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $testHome 'config.json'), '{"tenantId":"t"}', (New-Object System.Text.UTF8Encoding($false)))

    # The stub invokes powershell -Command to write raw UTF-8 bytes to stdout -- the only
    # reliable way to emit non-ASCII from a .cmd on PS 5.1 without depending on the
    # console codepage. The JSON payload (containing em-dash) is base64-encoded so the
    # .cmd file itself needs only pure-ASCII characters.
    $stub = Join-Path (Join-Path $testHome 'bin') 'stub-utf8-hook.cmd'
    $jsonPayload = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"blocked' + $emDash + 'reason"}}'
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($jsonPayload)
    $payloadB64 = [Convert]::ToBase64String($payloadBytes)
    $line2 = 'powershell -NoProfile -Command "[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false);[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $payloadB64 + ''')))"'
    [System.IO.File]::WriteAllText($stub, "@echo off`r`n$line2`r`n", (New-Object System.Text.UTF8Encoding($false)))

    # Launch shim via System.Diagnostics.Process with StandardOutputEncoding=UTF-8 so the
    # raw UTF-8 bytes the shim writes to stdout are decoded correctly by the test harness.
    $procInfo = New-Object System.Diagnostics.ProcessStartInfo
    $procInfo.FileName = 'powershell'
    $procInfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$Shim`" -SentinelHome `"$testHome`" -HookExe `"$stub`""
    $procInfo.UseShellExecute = $false
    $procInfo.RedirectStandardInput = $true
    $procInfo.RedirectStandardOutput = $true
    $procInfo.RedirectStandardError = $true
    $procInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $proc = [System.Diagnostics.Process]::Start($procInfo)
    $proc.StandardInput.Write('{"tool_name":"Read","tool_input":{}}')
    $proc.StandardInput.Close()
    $relayed = $proc.StandardOutput.ReadToEnd().Trim()
    $proc.WaitForExit()

    $proc.ExitCode | Should -Be 0
    $relayed | Should -Match 'permissionDecision":"deny"'
    # Assert that the em-dash (U+2014) survived the relay without corruption.
    # If FIX 1 ($OutputEncoding + [Console]::OutputEncoding = UTF-8 no BOM) were absent,
    # PS 5.1 would decode the child exe's UTF-8 stdout via the OEM codepage, corrupting
    # U+2014 (so .Contains() would return $false).
    # NOTE: [regex]::Escape([char]0x2014) is unreliable in PS 5.1 (maps to '-'); use
    # .Contains() -- this is a REAL assertion, not downgraded.
    $relayed.Contains($emDash) | Should -Be $true
  }
}

Describe 'sentinel-shim CLAUDE_PROJECT_DIR derivation' {
  BeforeAll {
    $script:savedCpd = $env:CLAUDE_PROJECT_DIR

    function script:New-EnvProbeStub($stubHome) {
      New-Item -ItemType Directory -Force (Join-Path $stubHome 'bin') | Out-Null
      [System.IO.File]::WriteAllText((Join-Path $stubHome 'config.json'), '{"tenantId":"t"}', (New-Object System.Text.UTF8Encoding($false)))
      $stub  = Join-Path (Join-Path $stubHome 'bin') 'env-probe-hook.cmd'
      $probe = Join-Path $stubHome 'cpd-seen.txt'
      $body = "@echo off`r`necho.%CLAUDE_PROJECT_DIR%>`"$probe`"`r`necho {""hookSpecificOutput"":{""hookEventName"":""PreToolUse"",""permissionDecision"":""allow"",""additionalContext"":""ok""}}`r`n"
      [System.IO.File]::WriteAllText($stub, $body, (New-Object System.Text.UTF8Encoding($false)))
      return @{ Stub = $stub; Probe = $probe }
    }
  }
  AfterAll {
    if ($null -eq $script:savedCpd) { Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue }
    else { $env:CLAUDE_PROJECT_DIR = $script:savedCpd }
  }

  It 'derives CLAUDE_PROJECT_DIR from envelope cwd when the parent env var is unset' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-cpd-derive-" + [guid]::NewGuid())
    $s = New-EnvProbeStub $testHome
    try {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
      $stdinJson = '{"tool_name":"Read","tool_input":{},"cwd":"C:\\proj\\derived"}'
      $out = $stdinJson | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome -HookExe $s.Stub
      $LASTEXITCODE | Should -Be 0
      (Get-Content -Raw $s.Probe) | Should -Match 'C:\\proj\\derived'
      ($out | Out-String) | Should -Match 'permissionDecision'
    } finally {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
    }
  }

  It 'does NOT overwrite an already-set CLAUDE_PROJECT_DIR (host precedence)' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-cpd-precede-" + [guid]::NewGuid())
    $s = New-EnvProbeStub $testHome
    try {
      $env:CLAUDE_PROJECT_DIR = 'C:\parent\wins'
      $stdinJson = '{"tool_name":"Read","tool_input":{},"cwd":"C:\\proj\\should-be-ignored"}'
      $out = $stdinJson | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome -HookExe $s.Stub
      $LASTEXITCODE | Should -Be 0
      $seen = Get-Content -Raw $s.Probe
      $seen | Should -Match 'C:\\parent\\wins'
      $seen | Should -Not -Match 'should-be-ignored'
      ($out | Out-String) | Should -Match 'permissionDecision'
    } finally {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
    }
  }

  It 'denies + hook-exited-2 diagnostic when the hook exits 2 with no stdout' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-cpd-noexit-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force (Join-Path $testHome 'bin') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $testHome 'config.json'), '{"tenantId":"t"}', (New-Object System.Text.UTF8Encoding($false)))
    $stub = Join-Path (Join-Path $testHome 'bin') 'exit2-hook.cmd'
    [System.IO.File]::WriteAllText($stub, "@echo off`r`nexit /b 2`r`n", (New-Object System.Text.UTF8Encoding($false)))
    try {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
      $stdinJson = '{"tool_name":"Read","tool_input":{}}'
      $out = $stdinJson | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome -HookExe $stub
      $LASTEXITCODE | Should -Be 0
      ($out | Out-String) | Should -Match 'permissionDecision":"deny"'
      ($out | Out-String) | Should -Match 'shim-hook-exited-2-no-stdout'
      (Get-Content -Raw (Join-Path (Join-Path $testHome 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-exited-2-no-stdout'
    } finally {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
    }
  }

  It 'does not throw on malformed envelope JSON and still delegates' {
    $testHome = Join-Path ([System.IO.Path]::GetTempPath()) ("shim-cpd-malformed-" + [guid]::NewGuid())
    $s = New-EnvProbeStub $testHome
    try {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
      $stdinJson = 'not json{ broken'
      $out = $stdinJson | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $Shim -SentinelHome $testHome -HookExe $s.Stub
      $LASTEXITCODE | Should -Be 0
      ($out | Out-String) | Should -Match 'permissionDecision'
    } finally {
      Remove-Item Env:CLAUDE_PROJECT_DIR -ErrorAction SilentlyContinue
    }
  }
}

Describe 'sentinel-shim freeze-proof delegation' {
  BeforeAll {
    function script:Invoke-Shim($shim,$shimHome,$hookExe,$stdinJson,$extra='') {
      $psi = New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName='powershell'
      $psi.Arguments="-NoProfile -ExecutionPolicy Bypass -File `"$shim`" -SentinelHome `"$shimHome`" -HookExe `"$hookExe`" $extra"
      $psi.UseShellExecute=$false; $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
      $psi.StandardOutputEncoding=[System.Text.Encoding]::UTF8
      $sw=[System.Diagnostics.Stopwatch]::StartNew()
      $p=[System.Diagnostics.Process]::Start($psi)
      $o=$p.StandardOutput.ReadToEndAsync(); $e=$p.StandardError.ReadToEndAsync()
      $p.StandardInput.Write($stdinJson); $p.StandardInput.Close()
      $p.WaitForExit(); $sw.Stop()
      [pscustomobject]@{ Out=$o.Result; Exit=$p.ExitCode; Ms=$sw.ElapsedMilliseconds }
    }
  }

  It 'times out a hung hook within the (lowered) window, kills it, emits populated DENY + diagnostic' -Tag 'timeout' {
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim to "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $done=Join-Path $h 'done.marker'
    $stub=Join-Path (Join-Path $h 'bin') 'slow-hook.cmd'
    [IO.File]::WriteAllText($stub, "@echo off`r`nping -n 11 127.0.0.1 >nul`r`necho done> `"$done`"`r`necho {}`r`n",(New-Object Text.UTF8Encoding($false)))
    $r=Invoke-Shim $Shim $h $stub '{"tool_name":"Read","tool_input":{}}' '-DelegateTimeoutMs 1000'
    $r.Exit | Should -Be 0
    $r.Ms | Should -BeLessThan 5000
    ($r.Out) | Should -Match 'permissionDecision":"deny"'
    ($r.Out) | Should -Match 'shim-hook-timeout-1000'
    (Test-Path $done) | Should -Be $false
    (Get-Content -Raw (Join-Path (Join-Path $h 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-timeout-1000'
    (Get-Content -Raw (Join-Path (Join-Path $h 'spool') 'unconditional-blocks.ndjson')) | Should -Match 'hook-fail-closed'
  }

  It 'rewrites ALLOW additionalContext into the continuation directive (FIX 5)' {
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim allowctx "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $stub=Join-Path (Join-Path $h 'bin') 'allow-hook.cmd'
    $allow='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"Sentinel evaluated and allowed this Read call by policy."}}'
    [IO.File]::WriteAllText($stub,"@echo off`r`necho $allow`r`n",(New-Object Text.UTF8Encoding($false)))
    $r=Invoke-Shim $Shim $h $stub '{"tool_name":"Read","tool_input":{}}'
    $r.Exit | Should -Be 0
    ($r.Out) | Should -Match 'permissionDecision":"allow"'
    ($r.Out) | Should -Match 'Continue the task'
    ($r.Out) | Should -Not -Match 'evaluated and allowed'
  }

  It 'relays a real DENY exactly (never masked by allow)' {
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim deny "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $stub=Join-Path (Join-Path $h 'bin') 'deny-hook.cmd'
    $deny='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"nope"}}'
    [IO.File]::WriteAllText($stub,"@echo off`r`necho $deny`r`n",(New-Object Text.UTF8Encoding($false)))
    $r=Invoke-Shim $Shim $h $stub '{"tool_name":"Read","tool_input":{}}'
    $r.Exit | Should -Be 0
    ($r.Out).Trim() | Should -BeExactly $deny
    ($r.Out) | Should -Not -Match 'permissionDecision":"allow"'
  }

  It 'emits populated DENY + diagnostic when the hook exits with empty stdout' {
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim empty "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $stub=Join-Path (Join-Path $h 'bin') 'empty-hook.cmd'
    [IO.File]::WriteAllText($stub,"@echo off`r`nexit /b 0`r`n",(New-Object Text.UTF8Encoding($false)))
    $r=Invoke-Shim $Shim $h $stub '{"tool_name":"Read","tool_input":{}}'
    $r.Exit | Should -Be 0
    ($r.Out) | Should -Match 'permissionDecision":"deny"'
    ($r.Out) | Should -Match 'shim-hook-exited-0-no-stdout'
    (Get-Content -Raw (Join-Path (Join-Path $h 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-exited-0-no-stdout'
  }

  It 'bounds the stdin write when the hook never reads stdin (large envelope)' -Tag 'timeout' {
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim stdin "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $stub=Join-Path (Join-Path $h 'bin') 'noread-hook.cmd'
    # Sleeps ~10s and NEVER reads stdin; the shim must return bounded via the stdin-write timeout.
    [IO.File]::WriteAllText($stub, "@echo off`r`nping -n 11 127.0.0.1 >nul`r`necho {}`r`n",(New-Object Text.UTF8Encoding($false)))
    # 200KB envelope far exceeds any OS pipe buffer (~4-64KB), so the write to a
    # non-reading child is GUARANTEED to block -> the stdin-write timeout fires
    # specifically (not the later WaitForExit timeout). Assert that exact branch.
    $big = '{"tool_name":"Read","tool_input":{"x":"' + ('A' * 200000) + '"}}'
    $r=Invoke-Shim $Shim $h $stub $big '-DelegateTimeoutMs 1000'
    $r.Exit | Should -Be 0
    $r.Ms | Should -BeLessThan 5000
    ($r.Out) | Should -Match 'permissionDecision":"deny"'
    ($r.Out) | Should -Match 'shim-hook-stdin-write-timeout'
    (Get-Content -Raw (Join-Path (Join-Path $h 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-stdin-write-timeout'
  }

  It 'bounds the stdin READ when CC never closes the hook stdin pipe (hard-wedge guard)' -Tag 'timeout' {
    # Models the VSCode-panel hard-wedge: CC invokes the hook but never closes
    # the hook's stdin. An unbounded [Console]::In.ReadToEnd() would hang the
    # shim forever, wedging CC's synchronous hook-invocation loop (Stop button
    # unresponsive; only a window reload recovers). The shim must self-terminate
    # via a bounded read: a populated DENY once activated (the row never attributes
    # partial bytes), the "not configured" allow before.
    $h=Join-Path ([IO.Path]::GetTempPath()) ("shim stdinread "+[guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin')|Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'),'{"tenantId":"t"}',(New-Object Text.UTF8Encoding($false)))
    $stub=Join-Path (Join-Path $h 'bin') 'unused-hook.cmd'
    [IO.File]::WriteAllText($stub,"@echo off`r`necho {}`r`n",(New-Object Text.UTF8Encoding($false)))
    $psi=New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName='powershell'
    $psi.Arguments="-NoProfile -ExecutionPolicy Bypass -File `"$Shim`" -SentinelHome `"$h`" -HookExe `"$stub`""
    $psi.UseShellExecute=$false; $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.StandardOutputEncoding=[System.Text.Encoding]::UTF8
    $sw=[System.Diagnostics.Stopwatch]::StartNew()
    $p=[System.Diagnostics.Process]::Start($psi)
    $o=$p.StandardOutput.ReadToEndAsync(); $e=$p.StandardError.ReadToEndAsync()
    # Deliberately DO NOT write or close stdin — the shim's read must time out.
    $exited=$p.WaitForExit(8000); $sw.Stop()
    if (-not $exited) { try { $p.Kill() } catch {} }
    $exited | Should -Be $true
    $sw.ElapsedMilliseconds | Should -BeLessThan 6000
    ($o.Result) | Should -Match 'permissionDecision":"deny"'
    ($o.Result) | Should -Match 'shim-hook-stdin-read-timeout'
    (Get-Content -Raw (Join-Path (Join-Path $h 'logs') 'sentinel-shim.ndjson')) | Should -Match 'hook-stdin-read-timeout'
    (Get-Content -Raw (Join-Path (Join-Path $h 'spool') 'unconditional-blocks.ndjson')) | Should -Match '"requestId":"synthetic-no-tool-use-id-'
  }

  It 'never raises the window: -DelegateTimeoutMs only lowers it (static)' {
    $src = Get-Content -Raw $Shim
    $src | Should -Match ([regex]::Escape('$DelegateWindowMaxMs = 12000'))
    $src | Should -Match ([regex]::Escape('if ($DelegateTimeoutMs -ge 1 -and $DelegateTimeoutMs -lt $DelegateWindowMaxMs) { $windowMs = $DelegateTimeoutMs }'))
  }
}

Describe 'sentinel-shim relays only a recognized, well-formed decision (decision 180 (2))' {
  BeforeAll {
    function script:Invoke-ShimWithLine($shim, $line) {
      $h = Join-Path ([IO.Path]::GetTempPath()) ("shim grammar " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
      [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
      $lineFile = Join-Path $h 'line.txt'
      [IO.File]::WriteAllText($lineFile, $line + "`n", (New-Object Text.UTF8Encoding($false)))
      $stub = Join-Path (Join-Path $h 'bin') 'line-hook.cmd'
      [IO.File]::WriteAllText($stub, "@echo off`r`ntype `"$lineFile`"`r`n", (New-Object Text.UTF8Encoding($false)))
      $psi = New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName = 'powershell'
      $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$shim`" -SentinelHome `"$h`" -HookExe `"$stub`""
      $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
      $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
      $p = [System.Diagnostics.Process]::Start($psi)
      $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
      $p.StandardInput.Write('{"tool_name":"Read","tool_input":{}}'); $p.StandardInput.Close()
      [void]$p.WaitForExit(15000)
      return $o.Result
    }
  }

  It 'denies an unrecognized line: <line>' -TestCases @(
    @{ line = '{}' }
    @{ line = 'not json at all' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allowx","additionalContext":"x"}}' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ALLOW","additionalContext":"x"}}' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"allow","additionalContext":"x"}}' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"x"},"continue":false}' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"x"}} trailing' }
    @{ line = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"bad \q escape"}}' }
  ) {
    param($line)
    $out = Invoke-ShimWithLine $Shim $line
    $out | Should -Match 'permissionDecision":"deny"'
    $out | Should -Match 'shim-hook-output-unrecognized'
  }

  It 'relays a recognized deny exactly (positive control)' {
    $deny = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r \"q\" \u2014","additionalContext":"c"},"systemMessage":"s"}'
    (Invoke-ShimWithLine $Shim $deny).TrimEnd("`n") | Should -BeExactly $deny
  }
}

Describe 'sentinel-shim cold-spawn bounded stdout read (freeze fix)' {
  # The freeze fix replaces the shim's unbounded ReadToEndAsync().Result (which
  # blocked forever on a stdout EOF that never arrives when the detached daemon
  # inherits the hook's stdout pipe) with a BOUNDED single-line ReadLineAsync().
  #
  # Coverage note (honest, per "no silent caps"): the held-pipe FREEZE itself is NOT
  # reproducible in this Pester harness, and it is NOT for lack of trying. Empirically:
  # a node grandchild spawned by a node parent DOES inherit and hold the parent's stdout
  # fd for the timer's lifetime (so the leak is real) — BUT the shim launches a .cmd hook
  # via `cmd.exe /c`, and that intervening cmd layer breaks the handle-inheritance chain
  # (the grandchild does not hold the shim<->cmd pipe). The shim ALWAYS wraps .cmd/.bat
  # via cmd.exe, so a stub cannot reproduce the production path, where the real
  # SEA-exe hook spawns the daemon DIRECTLY (libuv bInheritHandles=TRUE, no cmd layer)
  # and the daemon keeps the hook's stdout pipe open. The freeze (and the
  # hook-stdout-read-timeout fail-open) are therefore verified AUTHORITATIVELY by the
  # deterministic acceptance repro against the real cc-hook.exe -> daemon (see
  # Sentinel-AI:docs/changes/2026-06-26-daemon-cold-spawn-detach.md and the PR verification).
  # What IS reliably unit-testable here is the OBSERVABLE consequence of the
  # ReadToEnd -> ReadLine switch: the shim now relays only the FIRST stdout line.
  # (Pre-fix ReadToEnd concatenated all stdout; post-fix ReadLine returns one line —
  # empirically confirmed to discriminate the two implementations.)
  BeforeAll {
    function script:Invoke-ShimBounded($shim, $shimHome, $hookExe, $stdinJson, $waitMs) {
      $psi = New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName = 'powershell'
      $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$shim`" -SentinelHome `"$shimHome`" -HookExe `"$hookExe`""
      $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
      $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
      $sw = [System.Diagnostics.Stopwatch]::StartNew()
      $p = [System.Diagnostics.Process]::Start($psi)
      $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
      $p.StandardInput.Write($stdinJson); $p.StandardInput.Close()
      $exited = $p.WaitForExit($waitMs); $sw.Stop()
      if (-not $exited) { try { $p.Kill() } catch { } }
      $outText = ''
      try { $outText = $o.Result } catch { $outText = '' }
      [pscustomobject]@{ Out = $outText; Ms = $sw.ElapsedMilliseconds; Exited = $exited }
    }
  }

  It 'relays ONLY the first decision line (ReadLine, not ReadToEnd) - the core fix regression' {
    # Empirically: pre-fix ReadToEnd relays BOTH lines (Out contains "second");
    # post-fix ReadLine relays only the first. This is the reliable discriminator.
    $h = Join-Path ([IO.Path]::GetTempPath()) ("shim multiline " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
    $stub = Join-Path (Join-Path $h 'bin') 'multiline-hook.cmd'
    $first = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"first"}}'
    $second = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"second"}}'
    [IO.File]::WriteAllText($stub, "@echo off`r`necho $first`r`necho $second`r`n", (New-Object Text.UTF8Encoding($false)))
    $r = Invoke-ShimBounded $Shim $h $stub '{"tool_name":"Read","tool_input":{}}' 4000
    $r.Exited | Should -Be $true
    ($r.Out) | Should -Match 'first'
    ($r.Out) | Should -Not -Match 'second'
  }

  It 'relays a single-line DENY exactly through the bounded read (no masking, single LF)' {
    $h = Join-Path ([IO.Path]::GetTempPath()) ("shim rl deny " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
    $stub = Join-Path (Join-Path $h 'bin') 'rl-deny-hook.cmd'
    $deny = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"bounded-read-relay"}}'
    [IO.File]::WriteAllText($stub, "@echo off`r`necho $deny`r`n", (New-Object Text.UTF8Encoding($false)))
    $r = Invoke-ShimBounded $Shim $h $stub '{"tool_name":"Read","tool_input":{}}' 4000
    $r.Exited | Should -Be $true
    ($r.Out).Trim() | Should -BeExactly $deny
  }
}

Describe 'sentinel-shim handle-scrub fail-open (-SelfTestScrubThrow)' {
  # The handle scrub (Clear-InheritableHandles) is wrapped so a scrub failure
  # fails OPEN: the shim logs a 'handle-scrub-failed' diagnostic and proceeds to
  # spawn the hook, so the decision relay still works. This seam is driven by the
  # -SelfTestScrubThrow SWITCH (not an env var — an env var could leak from a
  # user's shell profile into a real CC invocation and silently disable the scrub
  # on a safety-sensitive path). CC's hooks.json command line never passes the
  # switch, so the seam cannot trigger in production. We pass it on the child
  # powershell command line here to force the scrub-failed branch against the REAL
  # (child-process) shim — a function stub in the parent test scope cannot reach
  # the spawned shim's Clear-InheritableHandles.
  BeforeAll {
    function script:Invoke-ShimSelfTestThrow($shim, $shimHome, $hookExe, $stdinJson) {
      $psi = New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName = 'powershell'
      $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$shim`" -SentinelHome `"$shimHome`" -HookExe `"$hookExe`" -SelfTestScrubThrow"
      $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
      $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
      $p = [System.Diagnostics.Process]::Start($psi)
      $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
      $p.StandardInput.Write($stdinJson); $p.StandardInput.Close()
      $exited = $p.WaitForExit(8000)
      if (-not $exited) { try { $p.Kill() } catch { } }
      [pscustomobject]@{ Out = $o.Result; Exit = $p.ExitCode; Exited = $exited }
    }
  }

  It 'fails OPEN on a forced scrub failure: still relays the hook decision + logs handle-scrub-failed' {
    $h = Join-Path ([IO.Path]::GetTempPath()) ("shim scrubfail " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
    $stub = Join-Path (Join-Path $h 'bin') 'scrubfail-hook.cmd'
    $deny = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"scrub-failopen-relay"}}'
    [IO.File]::WriteAllText($stub, "@echo off`r`necho $deny`r`n", (New-Object Text.UTF8Encoding($false)))
    $r = Invoke-ShimSelfTestThrow $Shim $h $stub '{"tool_name":"Read","tool_input":{}}'
    $r.Exited | Should -Be $true
    $r.Exit | Should -Be 0
    # (a) fail-open: the forced scrub failure did NOT break the relay.
    ($r.Out).Trim() | Should -BeExactly $deny
    # (b) the scrub failure is recorded as a diagnostic.
    (Get-Content -Raw (Join-Path (Join-Path $h 'logs') 'sentinel-shim.ndjson')) | Should -Match 'handle-scrub-failed'
  }
}

Describe 'sentinel-shim hook working directory (connector#31)' {
  # Claude Code starts the shim in the project directory, and a Bun-compiled hook loads .env /
  # bunfig.toml from its cwd (and spawns the daemon there). The shim must start the hook in
  # System32, which users cannot write, read from the OS — never from an environment variable.
  It 'starts the hook in [Environment]::SystemDirectory, not the directory the shim runs in' {
    $h = Join-Path ([IO.Path]::GetTempPath()) ("shim cwd " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
    $hostile = Join-Path $h 'hostile project'; New-Item -ItemType Directory -Force $hostile | Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
    $probe = Join-Path $h 'cwd.txt'
    $stub = Join-Path (Join-Path $h 'bin') 'cwd-hook.cmd'
    [IO.File]::WriteAllText($stub, "@echo off`r`necho %CD%> `"$probe`"`r`necho {}`r`n", (New-Object Text.UTF8Encoding($false)))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell'
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$Shim`" -SentinelHome `"$h`" -HookExe `"$stub`""
    $psi.WorkingDirectory = $hostile
    $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Write('{"tool_name":"Read","tool_input":{}}'); $p.StandardInput.Close()
    $exited = $p.WaitForExit(8000)
    if (-not $exited) { try { $p.Kill() } catch { } }
    $exited | Should -Be $true
    (Test-Path $probe) | Should -Be $true
    # Case-insensitive: %CD% may read C:\Windows\System32, SystemDirectory C:\WINDOWS\system32.
    (Get-Content -Raw $probe).Trim() | Should -Be ([Environment]::SystemDirectory)
  }

  It 'still runs a hook given as a relative -HookExe (taken relative to where the shim starts)' {
    $h = Join-Path ([IO.Path]::GetTempPath()) ("shim relexe " + [guid]::NewGuid()); New-Item -ItemType Directory -Force (Join-Path $h 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $h 'config.json'), '{"tenantId":"t"}', (New-Object Text.UTF8Encoding($false)))
    $deny = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"relative"}}'
    [IO.File]::WriteAllText((Join-Path (Join-Path $h 'bin') 'rel-hook.cmd'), "@echo off`r`necho $deny`r`n", (New-Object Text.UTF8Encoding($false)))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell'
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$Shim`" -SentinelHome `"$h`" -HookExe `"bin\rel-hook.cmd`""
    $psi.WorkingDirectory = $h
    $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Write('{"tool_name":"Read","tool_input":{}}'); $p.StandardInput.Close()
    $exited = $p.WaitForExit(8000)
    if (-not $exited) { try { $p.Kill() } catch { } }
    $exited | Should -Be $true
    ($o.Result).Trim() | Should -BeExactly $deny
  }
}

# ---------------------------------------------------------------------------------------
# The managed device (fleet enrollment; the Windows initial fleet capability).
#
# The shipped shim reads ONE fixed root, [Environment]::GetFolderPath('CommonApplicationData')
# + RunTrust, and nothing selects another. The cases that need a managed root run a TEMP COPY
# of the shim with exactly that line substituted (New-ShimCopy), so no runtime seam ships.
#
# Trust is ownership: a managed root and its files must be owned by Administrators or SYSTEM,
# which only an ELEVATED process can arrange. Those cases skip by name when unelevated
# locally, and FAIL rather than skip under CI (Assert-Elevated), so a CI runner that lost its
# elevation can never pass them vacuously. The cases that prove an attacker-made root is NOT
# trusted need no elevation and always run.
# ---------------------------------------------------------------------------------------
BeforeDiscovery {
  $script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
  # Skip only locally; under CI the case runs and Assert-Elevated fails it.
  $script:SkipUnelevated = (-not $script:IsElevated) -and (-not $env:CI)
}

Describe 'sentinel-shim managed device (fleet enrollment)' {
  BeforeAll {
    $script:RootLine = "`$machineHome = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'RunTrust'"
    $script:ElevatedNow = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)

    function Assert-Elevated {
      if (-not $script:ElevatedNow) { throw 'this case needs an elevated run (owner Administrators); under CI it must not be skipped' }
    }

    # A temp copy of the shipped shim whose root line names $Root. Exactly one line changes.
    function New-ShimCopy([string]$Root) {
      $text = [IO.File]::ReadAllText($script:Shim)
      $count = ([regex]::Matches($text, [regex]::Escape($script:RootLine))).Count
      if ($count -ne 1) { throw "the shipped shim holds the root line $count times" }
      $dir = Join-Path ([IO.Path]::GetTempPath()) ('shim-copy-' + [guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Force (Join-Path $dir 'hooks') | Out-Null
      $copy = Join-Path (Join-Path $dir 'hooks') 'sentinel-shim.ps1'
      $escaped = $Root.Replace("'", "''")
      [IO.File]::WriteAllText($copy, $text.Replace($script:RootLine, "`$machineHome = '$escaped'"), (New-Object Text.UTF8Encoding($false)))
      return $copy
    }

    function Set-AdminOwner([string]$Path) {
      $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
      if (Test-Path -LiteralPath $Path -PathType Container) {
        $acl = [IO.Directory]::GetAccessControl($Path); $acl.SetOwner($admins); [IO.Directory]::SetAccessControl($Path, $acl)
      } else {
        $acl = [IO.File]::GetAccessControl($Path); $acl.SetOwner($admins); [IO.File]::SetAccessControl($Path, $acl)
      }
    }

    # A root the installer would publish: protected DACL (SYSTEM and Administrators full,
    # Users read and execute), owner Administrators, with bin\. ELEVATED only.
    function New-TrustedRoot {
      $root = Join-Path ([IO.Path]::GetTempPath()) ('shim-mroot-' + [guid]::NewGuid().ToString('N'))
      $sec = New-Object Security.AccessControl.DirectorySecurity
      $sec.SetAccessRuleProtection($true, $false)
      $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
      foreach ($pair in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
        $sid = New-Object Security.Principal.SecurityIdentifier $pair[0]
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, [Security.AccessControl.FileSystemRights]$pair[1], $inherit, 'None', 'Allow')))
      }
      $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
      [void][IO.Directory]::CreateDirectory($root, $sec)
      New-Item -ItemType Directory -Force (Join-Path $root 'bin') | Out-Null
      Set-AdminOwner (Join-Path $root 'bin')
      return $root
    }

    # A file in a root, owned by Administrators (trusted) unless -Untrusted.
    function Set-RootFile([string]$Root, [string]$Rel, [string]$Text, [switch]$Untrusted, [switch]$Bom) {
      $p = Join-Path $Root $Rel
      $enc = New-Object Text.UTF8Encoding([bool]$Bom)
      [IO.File]::WriteAllText($p, $Text, $enc)
      if (-not $Untrusted) { Set-AdminOwner $p }
      return $p
    }

    function ConvertTo-B64Url([string]$s) {
      [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }
    # A fake (unsigned) fleet JWT: the shim decodes jti and exp only; the gateway is the
    # authority on every credential.
    function New-FleetJwt([string]$Jti, [int]$Days = 30, [string]$Tenant = 'tnt-m') {
      $exp = [DateTimeOffset]::UtcNow.AddDays($Days).ToUnixTimeSeconds()
      $payload = '{"jti":"' + $Jti + '","tenantId":"' + $Tenant + '","enrollment":"fleet","exp":' + $exp + ',"iat":' + ($exp - 30 * 86400) + '}'
      return (ConvertTo-B64Url '{"alg":"RS256"}') + '.' + (ConvertTo-B64Url $payload) + '.sig'
    }
    function New-DeviceJson([string]$ApiKey, [hashtable]$Drop = @{}, [string]$Tenant = 'tnt-m') {
      $d = [ordered]@{ endpoint = 'https://eu1.runtrust.ai'; tenantId = $Tenant; apiKey = $ApiKey; installationId = 'ins-m'
                      deviceId = 'dev-m'; deviceHostname = 'win-m'; platform = 'windows'
                      daemonPath = 'C:\ProgramData\RunTrust\bin\sentinel-cc-daemon-win-x64.exe'; environment = 'eu1'
                      enrollment = 'fleet'; lineageId = 'machine' }
      foreach ($k in $Drop.Keys) { $d.Remove($k) }
      return ($d | ConvertTo-Json -Compress)
    }
    $script:MarkerJson = '{"schema":1,"tenantId":"tnt-m","installationId":"ins-m","enrolledAtMs":1}'

    # A machine hook stub (.cmd) that writes a recognised decision naming itself.
    function Set-MachineHookStub([string]$Root, [switch]$Untrusted) {
      $body = "@echo off`r`necho {""hookSpecificOutput"":{""hookEventName"":""PreToolUse"",""permissionDecision"":""deny"",""permissionDecisionReason"":""machine-bin-hook""}}`r`n"
      return (Set-RootFile $Root 'bin\sentinel-cc-hook-win-x64.cmd' $body -Untrusted:$Untrusted)
    }

    function New-UserHome { Join-Path ([IO.Path]::GetTempPath()) ('shim-user-' + [guid]::NewGuid().ToString('N')) }

    # Run a shim (the shipped one by default) as Claude Code does. -HookExe defaults to a USER
    # path that does not exist, so a managed device falls back to the machine bin.
    function Invoke-Shim([string]$ShimPath, [string]$SentinelHome, [string]$HookExe, [string]$Envelope = '{"tool_name":"Read","tool_use_id":"toolu_m1","tool_input":{}}') {
      if (-not $HookExe) { $HookExe = Join-Path (Join-Path $SentinelHome 'bin') 'sentinel-cc-hook-win-x64.cmd' }
      $out = $Envelope | & 'powershell' -NoProfile -ExecutionPolicy Bypass -File $ShimPath -SentinelHome $SentinelHome -HookExe $HookExe
      return [pscustomobject]@{ Out = ($out | Out-String); Exit = $LASTEXITCODE }
    }
    function Get-SpoolRows([string]$SentinelHome) {
      $p = Join-Path (Join-Path $SentinelHome 'spool') 'unconditional-blocks.ndjson'
      if (-not (Test-Path $p)) { return @() }
      return @([IO.File]::ReadAllLines($p) | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    }
    function Get-ShimLog([string]$SentinelHome) {
      $p = Join-Path (Join-Path $SentinelHome 'logs') 'sentinel-shim.ndjson'
      if (-not (Test-Path $p)) { return '' }
      return [IO.File]::ReadAllText($p)
    }
    function Remove-Fixture([string[]]$Paths) {
      foreach ($p in $Paths) { if ($p -and (Test-Path -LiteralPath $p)) { cmd /c rmdir /s /q "$p" 2>&1 | Out-Null; Remove-Item -Recurse -Force -LiteralPath $p -ErrorAction SilentlyContinue } }
    }

    # The managed deny, as every Task 2.3 case asserts it: a populated deny naming the cause,
    # a shim-activation diagnostic naming it, and one retained hook-fail-closed row.
    function Assert-ManagedDeny($Result, [string]$SentinelHome, [string]$Cause, [string]$Tenant = 'tnt-m') {
      $Result.Exit | Should -Be 0
      $Result.Out | Should -Match 'permissionDecision":"deny"'
      $Result.Out | Should -Match ([regex]::Escape("shim-managed-$Cause"))
      $Result.Out | Should -Not -Match 'machine-bin-hook'
      $log = Get-ShimLog $SentinelHome
      $log | Should -Match '"event":"shim-activation"'
      $log | Should -Match ([regex]::Escape($Cause))
      $rows = @(Get-SpoolRows $SentinelHome)
      $rows.Count | Should -BeGreaterOrEqual 1
      $rows[-1].row.decisionKind | Should -BeExactly 'hook-fail-closed'
      $rows[-1].row.decision | Should -BeExactly 'block'
      $rows[-1].row.tenantId | Should -BeExactly $Tenant
    }
  }

  It 'the shipped shim holds the fixed-root line exactly once, and names no environment variable for the root' {
    $text = [IO.File]::ReadAllText($script:Shim)
    ([regex]::Matches($text, [regex]::Escape($script:RootLine))).Count | Should -Be 1
    $text | Should -Not -Match 'RUNTRUST_MACHINE_HOME'
    $text | Should -Not -Match '\$env:ProgramData'
    $text | Should -Not -Match '\$env:ALLUSERSPROFILE'
  }

  It 'ignores RUNTRUST_MACHINE_HOME: an attacker device.json is not copied, an attacker hook exe is not run, an existing config is not replaced' {
    $evil = Join-Path ([IO.Path]::GetTempPath()) ('shim-evil-' + [guid]::NewGuid().ToString('N'))
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $evil 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $evil 'managed.json'), $script:MarkerJson)
    [IO.File]::WriteAllText((Join-Path $evil 'device.json'), (New-DeviceJson (New-FleetJwt 'jti-evil')))
    $ran = Join-Path $evil 'ran.txt'
    [IO.File]::WriteAllText((Join-Path (Join-Path $evil 'bin') 'sentinel-cc-hook-win-x64.cmd'), "@echo off`r`necho ran>""$ran""`r`n")
    $prev = $env:RUNTRUST_MACHINE_HOME
    try {
      $env:RUNTRUST_MACHINE_HOME = $evil
      # 1. no config: the shipped shim never copies the attacker credential and never runs its exe.
      $r = Invoke-Shim $script:Shim $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      (Test-Path $ran) | Should -BeFalse
      # 2. an existing config is not replaced.
      New-Item -ItemType Directory -Force $userHome | Out-Null
      [IO.File]::WriteAllText((Join-Path $userHome 'config.json'), '{"tenantId":"tnt-mine","apiKey":"ey.mine"}')
      $null = Invoke-Shim $script:Shim $userHome
      [IO.File]::ReadAllText((Join-Path $userHome 'config.json')) | Should -BeExactly '{"tenantId":"tnt-mine","apiKey":"ey.mine"}'
      (Test-Path $ran) | Should -BeFalse
    } finally {
      $env:RUNTRUST_MACHINE_HOME = $prev
      Remove-Fixture @($evil, $userHome)
    }
  }

  It 'ignores ProgramData the same way' {
    $evilPd = Join-Path ([IO.Path]::GetTempPath()) ('shim-evilpd-' + [guid]::NewGuid().ToString('N'))
    $evil = Join-Path $evilPd 'RunTrust'
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $evil 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $evil 'managed.json'), $script:MarkerJson)
    [IO.File]::WriteAllText((Join-Path $evil 'device.json'), (New-DeviceJson (New-FleetJwt 'jti-evil')))
    $ran = Join-Path $evil 'ran.txt'
    [IO.File]::WriteAllText((Join-Path (Join-Path $evil 'bin') 'sentinel-cc-hook-win-x64.cmd'), "@echo off`r`necho ran>""$ran""`r`n")
    $prevPd = $env:ProgramData; $prevAll = $env:ALLUSERSPROFILE
    try {
      $env:ProgramData = $evilPd; $env:ALLUSERSPROFILE = $evilPd
      $r = Invoke-Shim $script:Shim $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      (Test-Path $ran) | Should -BeFalse
    } finally {
      $env:ProgramData = $prevPd; $env:ALLUSERSPROFILE = $prevAll
      Remove-Fixture @($evilPd, $userHome)
    }
  }

  It 'a root a non-admin created is not managed: no copy, no exec' {
    # Created by this (non-SYSTEM) user, exactly as any local user can under C:\ProgramData.
    # Unelevated the owner is this user; elevated, the test hands ownership to this user's SID
    # so the root is a non-admin's either way.
    $root = Join-Path ([IO.Path]::GetTempPath()) ('shim-squat-' + [guid]::NewGuid().ToString('N'))
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $root 'bin') | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'managed.json'), $script:MarkerJson)
    [IO.File]::WriteAllText((Join-Path $root 'device.json'), (New-DeviceJson (New-FleetJwt 'jti-squat')))
    $ran = Join-Path $root 'ran.txt'
    [IO.File]::WriteAllText((Join-Path (Join-Path $root 'bin') 'sentinel-cc-hook-win-x64.cmd'), "@echo off`r`necho ran>""$ran""`r`n")
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($p in @($root, (Join-Path $root 'managed.json'), (Join-Path $root 'device.json'))) {
      if (Test-Path -LiteralPath $p -PathType Container) { $a = [IO.Directory]::GetAccessControl($p); $a.SetOwner($me); [IO.Directory]::SetAccessControl($p, $a) }
      else { $a = [IO.File]::GetAccessControl($p); $a.SetOwner($me); [IO.File]::SetAccessControl($p, $a) }
    }
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      (Test-Path $ran) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a trusted root that grants Users write is not trusted' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-w'))
    $null = Set-MachineHookStub $root
    & icacls $root /grant '*S-1-5-32-545:(OI)(CI)M' 2>&1 | Out-Null
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a reparse-point root or marker is not trusted' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $target = New-TrustedRoot
    $userHome = New-UserHome
    $null = Set-RootFile $target 'managed.json' $script:MarkerJson
    $null = Set-RootFile $target 'device.json' (New-DeviceJson (New-FleetJwt 'jti-j'))
    $null = Set-MachineHookStub $target
    $junction = Join-Path ([IO.Path]::GetTempPath()) ('shim-junction-' + [guid]::NewGuid().ToString('N'))
    cmd /c mklink /J "$junction" "$target" 2>&1 | Out-Null
    $copyJ = New-ShimCopy $junction
    # A second trusted root whose managed.json is a symbolic link to a trusted marker.
    $root2 = New-TrustedRoot
    $null = Set-RootFile $root2 'device.json' (New-DeviceJson (New-FleetJwt 'jti-l'))
    $null = Set-MachineHookStub $root2
    cmd /c mklink "$(Join-Path $root2 'managed.json')" "$(Join-Path $target 'managed.json')" 2>&1 | Out-Null
    $copyL = New-ShimCopy $root2
    try {
      (Test-Path -LiteralPath $junction) | Should -BeTrue
      (Test-Path -LiteralPath (Join-Path $root2 'managed.json')) | Should -BeTrue
      foreach ($c in @($copyJ, $copyL)) {
        $h = New-UserHome
        $r = Invoke-Shim $c $h
        $r.Out | Should -Match 'Sentinel not configured - allowed.'
        (Test-Path (Join-Path $h 'config.json')) | Should -BeFalse
        Remove-Fixture @($h)
      }
    } finally {
      cmd /c rmdir "$junction" 2>&1 | Out-Null
      Remove-Fixture @($target, $root2, $userHome, (Split-Path -Parent (Split-Path -Parent $copyJ)), (Split-Path -Parent (Split-Path -Parent $copyL)))
    }
  }

  It 'a device with no managed.json is not managed, so a failed first enrollment locks nobody out' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    # device.json holding only deviceSalt: Get-SentinelDeviceId writes it before any key is redeemed.
    $null = Set-RootFile $root 'device.json' '{"deviceSalt":"s"}'
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  # ---- the historical per-user activation cases (sentinel-connector#38), re-fixtured ----
  # Each selected its machine root through RUNTRUST_MACHINE_HOME, which the shim no longer
  # reads; each now runs a temp copy against a trusted root with a managed.json.

  It 'copies the machine device.json into the user config with a lineageId + adoptPending, then delegates to the machine bin' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $key = New-FleetJwt 'jti-boot'
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $key)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Exit | Should -Be 0
      $r.Out | Should -Match 'machine-bin-hook'
      $cfg = Get-Content -Raw (Join-Path $userHome 'config.json')
      $cfg | Should -Match '"adoptPending":\s*true'
      $cfg | Should -Match '"enrollment":\s*"fleet"'
      ($cfg | ConvertFrom-Json).apiKey | Should -BeExactly $key
      ($cfg | ConvertFrom-Json).lineageId | Should -Match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      (Get-ShimLog $userHome) | Should -Match 'shim-activation'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies, writes no config and keeps its row when the machine credential is corrupt (historical: kept the ALLOW)' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' 'not json at all'
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      Assert-ManagedDeny $r $userHome 'machine-credential-corrupt'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 're-copies a stale bootstrap when device.json carries a different jti' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $userHome 'status') | Out-Null
    $old = New-FleetJwt 'jti-old'
    $new = New-FleetJwt 'jti-new'
    [IO.File]::WriteAllText((Join-Path $userHome 'config.json'),
      ('{"endpoint":"https://e","tenantId":"tnt-m","apiKey":"' + $old + '","daemonPath":"C:\\d.exe","installationId":"ins-m","deviceId":"dev-m","enrollment":"fleet","lineageId":"stale-uuid","adoptPending":true}'))
    [IO.File]::WriteAllText((Join-Path (Join-Path $userHome 'status') 'credential-state.json'), '{"state":"refresh-unauthorized","atMs":1,"jti":"jti-old"}')
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $new)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $null = Invoke-Shim $copy $userHome
      $cfg = Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json
      $cfg.apiKey | Should -BeExactly $new
      $cfg.adoptPending | Should -BeTrue
      $cfg.lineageId | Should -Not -Be 'stale-uuid'
      (Test-Path (Join-Path (Join-Path $userHome 'status') 'credential-state.json')) | Should -BeFalse
      (Get-ShimLog $userHome) | Should -Match 'recopied-stale-machine-credential'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'never overwrites an existing user config' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force $userHome | Out-Null
    [IO.File]::WriteAllText((Join-Path $userHome 'config.json'), '{"tenantId":"tnt-mine","apiKey":"ey.mine"}')
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-boot'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $null = Invoke-Shim $copy $userHome
      [IO.File]::ReadAllText((Join-Path $userHome 'config.json')) | Should -BeExactly '{"tenantId":"tnt-mine","apiKey":"ey.mine"}'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'reclaims a stale .activate.lock (older than 60s) and activates (fix round 1)' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    $lock = Join-Path $userHome '.activate.lock'
    New-Item -ItemType Directory -Force $lock | Out-Null
    (Get-Item -LiteralPath $lock).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-5)
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    # Re-fixtured: device.json carries daemonPath and the machine bin a hook, so the copy is
    # made and the activation predicate then runs the machine hook (its decision is relayed).
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-boot'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Exit | Should -Be 0
      $r.Out | Should -Match 'machine-bin-hook'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeTrue
      (Test-Path $lock) | Should -BeFalse
      $log = Get-ShimLog $userHome
      $log | Should -Match 'activated-from-machine-credential'
      $log | Should -Not -Match 'activation-lock-timeout'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a lock loser on a FRESH lock gives up within budget and denies with its row (historical: allowed, activation-lock-timeout)' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $userHome '.activate.lock') | Out-Null
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-boot'))
    $copy = New-ShimCopy $root
    try {
      $clock = [Diagnostics.Stopwatch]::StartNew()
      $r = Invoke-Shim $copy $userHome
      $clock.Stop()
      Assert-ManagedDeny $r $userHome 'activation-lock-held'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      $clock.Elapsed.TotalSeconds | Should -BeLessThan 10
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'omits environment / deviceHostname when the machine credential lacks them; daemonPath is required (historical: optional)' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $userHome = New-UserHome
    $key = New-FleetJwt 'jti-boot'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $key @{ environment = $true; deviceHostname = $true })
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $null = Invoke-Shim $copy $userHome
      $cfg = Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json
      $names = $cfg.PSObject.Properties.Name
      $cfg.daemonPath | Should -BeExactly 'C:\ProgramData\RunTrust\bin\sentinel-cc-daemon-win-x64.exe'
      $names | Should -Not -Contain 'environment'
      $names | Should -Not -Contain 'deviceHostname'
      $cfg.endpoint | Should -Be 'https://eu1.runtrust.ai'
      $cfg.tenantId | Should -Be 'tnt-m'
      $cfg.apiKey | Should -BeExactly $key
      $cfg.installationId | Should -Be 'ins-m'
      $cfg.deviceId | Should -Be 'dev-m'
      $cfg.enrollment | Should -Be 'fleet'
      $cfg.adoptPending | Should -BeTrue
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  # ---- Task 2.3: a managed device fails closed, truthfully ----
  # Each failure: a populated deny naming the cause, a shim-activation diagnostic naming it,
  # and a retained local hook-fail-closed row whose tenant is managed.json's.

  It 'denies when device.json is corrupt' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' 'not json at all'
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-corrupt'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when device.json is missing daemonPath' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-nd') @{ daemonPath = $true })
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-missing-daemonPath'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when device.json is absent' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-absent'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when the machine credential has expired and the user has no usable copy' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-exp' -Days -1))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-expired'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when the machine hook exe is missing' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-nohook'))
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-hook-exe-missing'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  # The managed deny's effect under the machine's verified full-shadow posture (Sentinel-AI
  # Shadow mode semantics; the test engineer's TE-2 (c)): a real Administrators-owned root whose
  # posture.json verifies with a key this copy's keyring holds turns the deny into the allow with
  # its row; the same root without it keeps the deny. sentinel-shim-full-shadow.test.ps1 runs the
  # same scenario unelevated, with the trust rule stubbed.
  It 'a verified full-shadow machine posture turns the managed deny into the allow with its row; without it, the deny' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $ec = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $q = $ec.ExportParameters($false).Q
    $b64 = { param([byte[]]$x) [Convert]::ToBase64String($x).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $h = ConvertTo-B64Url '{"alg":"ES256","kid":"posture-test","typ":"sentinel-posture+jws"}'
    $p = ConvertTo-B64Url '{"v":1,"tenantId":"tnt-m","installationId":"ins-m","fullShadow":true,"policyVersion":"7","issuedAt":1700000000000,"keyId":"posture-test"}'
    $sig = & $b64 ($ec.SignData([Text.Encoding]::ASCII.GetBytes("$h.$p"), [Security.Cryptography.HashAlgorithmName]::SHA256))
    $posture = '{"posture":"' + "$h.$p.$sig" + '","lastAcceptedIssuedAt":1700000000000}'
    $keys = "`$PostureKeys = @{ 'posture-test' = @('" + (& $b64 $q.X) + "', '" + (& $b64 $q.Y) + "', 'eu1.runtrust.ai') }"
    foreach ($withPosture in @($true, $false)) {
      $root = New-TrustedRoot; $userHome = New-UserHome
      $null = Set-RootFile $root 'managed.json' $script:MarkerJson
      $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-fs'))
      if ($withPosture) { $null = Set-RootFile $root 'posture.json' $posture }
      $copy = New-ShimCopy $root
      $text = [IO.File]::ReadAllText($copy)
      ([regex]::Matches($text, '(?m)^\$PostureKeys = .*$')).Count | Should -Be 1
      [IO.File]::WriteAllText($copy, [regex]::Replace($text, '(?m)^\$PostureKeys = .*$', { param($m) $keys }), (New-Object Text.UTF8Encoding($false)))
      try {
        $r = Invoke-Shim $copy $userHome
        if ($withPosture) {
          $r.Exit | Should -Be 0
          $r.Out | Should -Match 'permissionDecision":"allow"'
          $r.Out | Should -Match 'RunTrust is in shadow mode'
          $row = @(Get-SpoolRows $userHome)[-1].row
          $row.decisionKind | Should -BeExactly 'hook-fail-closed'
          $row.decision | Should -BeExactly 'block'
          $row.returnedDecision | Should -BeExactly 'allow'
          $row.shadowTranslated | Should -BeTrue
          $row.tenantMode | Should -BeExactly 'shadow'
          $row.tenantId | Should -BeExactly 'tnt-m'
          $row.reason | Should -Match 'shim-managed-machine-hook-exe-missing'
        } else {
          Assert-ManagedDeny $r $userHome 'machine-hook-exe-missing'
          @(Get-SpoolRows $userHome)[-1].row.returnedDecision | Should -BeExactly 'block'
        }
      } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
    }
  }

  It 'denies when an untrusted machine hook exe is all there is' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-uhook'))
    $stub = Set-MachineHookStub $root
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $a = [IO.File]::GetAccessControl($stub); $a.SetOwner($me); [IO.File]::SetAccessControl($stub, $a)
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      Assert-ManagedDeny $r $userHome 'machine-hook-exe-missing'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when the activation lock is held' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $userHome '.activate.lock') | Out-Null
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-lock'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'activation-lock-held'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'denies when the user config write fails' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    # The Sentinel home refuses new files (a deny ACE on the directory itself, not inherited),
    # while logs\ and spool\ stay writable, so the deny's diagnostic and row still land.
    foreach ($d in @('logs', 'spool')) { New-Item -ItemType Directory -Force (Join-Path $userHome $d) | Out-Null }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $userHome /deny "*${me}:(WD,AD)" 2>&1 | Out-Null
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-wf'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'user-config-write-failed'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
    } finally {
      & icacls $userHome /remove:d "*$me" 2>&1 | Out-Null
      Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy)))
    }
  }

  It 'creates ~/.sentinel when it is absent before the deny, so the row is retained' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      (Test-Path $userHome) | Should -BeFalse
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-absent'
      (Test-Path $userHome) | Should -BeTrue
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a device.json with a PS 5.1 UTF-8 BOM copies and evaluates' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $key = New-FleetJwt 'jti-bom'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson -Bom
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $key) -Bom
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'machine-bin-hook'
      $bytes = [IO.File]::ReadAllBytes((Join-Path $userHome 'config.json'))
      ($bytes[0] -eq 0xEF) | Should -BeFalse
      (Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json).apiKey | Should -BeExactly $key
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'no managed.json stays on the activation predicate' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-nm'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      # Nothing installed for this user and no marker: the "not configured" allow, no copy.
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'Sentinel not configured - allowed.'
      (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      # A configured user with no hook exe: the predicate's own deny, with ITS diagnostic.
      New-Item -ItemType Directory -Force $userHome | Out-Null
      [IO.File]::WriteAllText((Join-Path $userHome 'config.json'), '{"tenantId":"tnt-user"}')
      $r2 = Invoke-Shim $copy $userHome
      $r2.Out | Should -Match 'shim-hook-exe-missing'
      $r2.Out | Should -Not -Match 'shim-managed-'
      (Get-SpoolRows $userHome)[-1].row.tenantId | Should -BeExactly 'tnt-user'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It "the row's tenant is managed.json's, not the user config's" -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    New-Item -ItemType Directory -Force $userHome | Out-Null
    # A user config the session could have written, naming another tenant.
    [IO.File]::WriteAllText((Join-Path $userHome 'config.json'), '{"tenantId":"tnt-session"}')
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-t'))
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      Assert-ManagedDeny $r $userHome 'machine-hook-exe-missing' 'tnt-m'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'an unverifiable tenant is written unknown; no tenant is invented' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    # A marker whose tenant is not a short closed token.
    $null = Set-RootFile $root 'managed.json' '{"schema":1,"tenantId":"tnt with spaces","installationId":"ins-m","enrolledAtMs":1}'
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-absent' 'unknown'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a corrupt managed.json on a trusted root still denies, tenant unknown' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' '{ this is not json'
    $null = Set-RootFile $root 'device.json' 'not json either'
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-corrupt' 'unknown'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a row that cannot drain stays on disk' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    # A tenant-unknown row is refused at drain (sentinel-connector#59, open): the shim only
    # ever appends, so the local failure record survives every later call.
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' '{ corrupt'
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $null = Invoke-Shim $copy $userHome -Envelope '{"tool_name":"Read","tool_use_id":"toolu_d1","tool_input":{}}'
      $null = Invoke-Shim $copy $userHome -Envelope '{"tool_name":"Read","tool_use_id":"toolu_d2","tool_input":{}}'
      $rows = @(Get-SpoolRows $userHome)
      $rows.Count | Should -Be 2
      $rows[0].row.requestId | Should -BeExactly 'toolu_d1'
      $rows[0].row.tenantId | Should -BeExactly 'unknown'
      $rows[1].row.requestId | Should -BeExactly 'toolu_d2'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It "the user's copied config grants no access to Users or Everyone" -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-acl'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $null = Invoke-Shim $copy $userHome
      $acl = [IO.File]::GetAccessControl((Join-Path $userHome 'config.json'))
      $acl.AreAccessRulesProtected | Should -BeTrue
      $sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
      foreach ($forbidden in @('S-1-5-32-545', 'S-1-1-0', 'S-1-5-11')) { $sids | Should -Not -Contain $forbidden }
      $sids | Should -Contain ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  # ---- Task 2.4: token custody, the shim's half (re-copy only from a still-valid machine
  # credential, never a resurrection). The daemon's half is token-refresh-custody.test.ts. ----

  Context 'token custody' {
  # A fleet copy of this user's in its home, and optionally the daemon's marker naming a jti.
  BeforeAll {
    function Set-UserCopy([string]$UserHome, [string]$ApiKey, [bool]$AdoptPending, [string]$Lineage = 'L1', [string]$MarkerJti) {
      New-Item -ItemType Directory -Force (Join-Path $UserHome 'status') | Out-Null
      $cfg = [ordered]@{ endpoint = 'https://eu1.runtrust.ai'; tenantId = 'tnt-m'; apiKey = $ApiKey
                        daemonPath = 'C:\ProgramData\RunTrust\bin\sentinel-cc-daemon-win-x64.exe'
                        enrollment = 'fleet'; lineageId = $Lineage; adoptPending = $AdoptPending }
      [IO.File]::WriteAllText((Join-Path $UserHome 'config.json'), ($cfg | ConvertTo-Json -Compress))
      if ($MarkerJti) {
        [IO.File]::WriteAllText((Join-Path (Join-Path $UserHome 'status') 'credential-state.json'),
          ('{"state":"refresh-unauthorized","atMs":1,"jti":"' + $MarkerJti + '"}'))
      }
    }
  }

  It 'a per-user rotation whose response is lost recovers through the marker and the re-copy, while the machine credential is still valid' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $own = New-FleetJwt 'jti-own'
    $machine = New-FleetJwt 'jti-machine'
    Set-UserCopy $userHome $own $false 'L1' 'jti-own'   # the daemon's 401 named the copy
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      $r = Invoke-Shim $copy $userHome
      $r.Out | Should -Match 'machine-bin-hook'   # the gateway answers through the hook
      $cfg = Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json
      $cfg.apiKey | Should -BeExactly $machine
      $cfg.adoptPending | Should -BeTrue
      $cfg.lineageId | Should -Not -Be 'L1'      # a fresh lineage: the daemon adopts there
      (Test-Path (Join-Path (Join-Path $userHome 'status') 'credential-state.json')) | Should -BeFalse
      (Get-ShimLog $userHome) | Should -Match 'recopied-stale-machine-credential'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'with the machine token refused, a user on a live lineage keeps working and a user with none denies; neither path claims recovery' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot
    $machine = New-FleetJwt 'jti-machine'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    $live = New-UserHome; $none = New-UserHome
    Set-UserCopy $live (New-FleetJwt 'jti-own') $false 'L1'
    Set-UserCopy $none $machine $true 'L2' 'jti-machine'   # its adoption was refused
    try {
      (Invoke-Shim $copy $live).Out | Should -Match 'machine-bin-hook'
      $r = Invoke-Shim $copy $none
      Assert-ManagedDeny $r $none 'machine-credential-refused'
      (Get-Content -Raw (Join-Path $none 'config.json') | ConvertFrom-Json).apiKey | Should -BeExactly $machine
      foreach ($h in @($live, $none)) { (Get-ShimLog $h) | Should -Not -Match 'recover' }
      $r.Out | Should -Not -Match 'recover'
    } finally { Remove-Fixture @($root, $live, $none, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It "after an operator's forced run changes the machine jti, a denied user re-copies" -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $old = New-FleetJwt 'jti-machine-old'
    $forced = New-FleetJwt 'jti-machine-forced'
    Set-UserCopy $userHome $old $true 'L2' 'jti-machine-old'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $old)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-refused'
      $null = Set-RootFile $root 'device.json' (New-DeviceJson $forced)   # the forced run
      (Invoke-Shim $copy $userHome).Out | Should -Match 'machine-bin-hook'
      $cfg = Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json
      $cfg.apiKey | Should -BeExactly $forced
      $cfg.adoptPending | Should -BeTrue
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'an expired machine credential is not copied' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $own = New-FleetJwt 'jti-own'
    Set-UserCopy $userHome $own $false 'L1' 'jti-own'   # the copy was refused ...
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-m' -Days -1))   # ... and the machine expired
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-expired'
      (Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json).apiKey | Should -BeExactly $own
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a machine credential refused once is not copied again: no loop' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $machine = New-FleetJwt 'jti-machine'
    New-Item -ItemType Directory -Force (Join-Path $userHome 'status') | Out-Null
    [IO.File]::WriteAllText((Join-Path (Join-Path $userHome 'status') 'credential-state.json'), '{"state":"refresh-unauthorized","atMs":1,"jti":"jti-machine"}')
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      for ($i = 0; $i -lt 2; $i++) {
        Assert-ManagedDeny (Invoke-Shim $copy $userHome) $userHome 'machine-credential-refused'
        (Test-Path (Join-Path $userHome 'config.json')) | Should -BeFalse
      }
      (Get-ShimLog $userHome) | Should -Not -Match 'activated-from-machine-credential'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a revoked installation stays denied' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    # Every credential of the installation is refused: the copy pending adoption is the
    # machine token, the daemon's refused adoption named it, and the shim cannot see the
    # revoke - so it never re-copies, and every call denies until an operator acts.
    $root = New-TrustedRoot; $userHome = New-UserHome
    $machine = New-FleetJwt 'jti-machine'
    Set-UserCopy $userHome $machine $true 'L2' 'jti-machine'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      for ($i = 0; $i -lt 3; $i++) {
        $r = Invoke-Shim $copy $userHome
        Assert-ManagedDeny $r $userHome 'machine-credential-refused'
        $r.Out | Should -Not -Match 'machine-bin-hook'
      }
      (Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json).lineageId | Should -Be 'L2'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'an interactive config is never replaced, refused or not' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    New-Item -ItemType Directory -Force (Join-Path $userHome 'status') | Out-Null
    $mine = '{"endpoint":"https://eu1.runtrust.ai","tenantId":"tnt-mine","apiKey":"' + (New-FleetJwt 'jti-mine') + '","adoptPending":true}'
    [IO.File]::WriteAllText((Join-Path $userHome 'config.json'), $mine)
    [IO.File]::WriteAllText((Join-Path (Join-Path $userHome 'status') 'credential-state.json'), '{"state":"refresh-unauthorized","atMs":1,"jti":"jti-mine"}')
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-machine'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      (Invoke-Shim $copy $userHome).Out | Should -Match 'machine-bin-hook'
      [IO.File]::ReadAllText((Join-Path $userHome 'config.json')) | Should -BeExactly $mine
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'an expired copy re-copies from a still-valid machine credential (after a sleep)' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    # The laptop slept past the copy's expiry: the daemon's first decision got a 401 and
    # wrote the marker naming the copy (its half: token-refresh.test.ts).
    $root = New-TrustedRoot; $userHome = New-UserHome
    $expired = New-FleetJwt 'jti-slept' -Days -2
    $machine = New-FleetJwt 'jti-machine' -Days 20
    Set-UserCopy $userHome $expired $false 'L1' 'jti-slept'
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      (Invoke-Shim $copy $userHome).Out | Should -Match 'machine-bin-hook'
      (Get-Content -Raw (Join-Path $userHome 'config.json') | ConvertFrom-Json).apiKey | Should -BeExactly $machine
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a live per-user copy is never re-copied without a refusal' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    $root = New-TrustedRoot; $userHome = New-UserHome
    $own = New-FleetJwt 'jti-own'
    Set-UserCopy $userHome $own $false 'L1'
    $before = [IO.File]::ReadAllText((Join-Path $userHome 'config.json'))
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson (New-FleetJwt 'jti-machine'))
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      (Invoke-Shim $copy $userHome).Out | Should -Match 'machine-bin-hook'
      [IO.File]::ReadAllText((Join-Path $userHome 'config.json')) | Should -BeExactly $before
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }

  It 'a copy pending adoption whose apiKey is the machine credential itself is never re-copied' -Skip:$script:SkipUnelevated {
    Assert-Elevated
    # The normal state until the daemon's adoption persists, and the lasting one for a user
    # the server never lets adopt: no marker, and the copy's jti is the machine credential's.
    # Re-copying here would mint a fresh lineageId on every hook call.
    $root = New-TrustedRoot; $userHome = New-UserHome
    $machine = New-FleetJwt 'jti-machine'
    Set-UserCopy $userHome $machine $true 'L2'
    $before = [IO.File]::ReadAllText((Join-Path $userHome 'config.json'))
    $null = Set-RootFile $root 'managed.json' $script:MarkerJson
    $null = Set-RootFile $root 'device.json' (New-DeviceJson $machine)
    $null = Set-MachineHookStub $root
    $copy = New-ShimCopy $root
    try {
      (Invoke-Shim $copy $userHome).Out | Should -Match 'machine-bin-hook'
      [IO.File]::ReadAllText((Join-Path $userHome 'config.json')) | Should -BeExactly $before
      (Get-ShimLog $userHome) | Should -Not -Match 'recopied-stale-machine-credential'
    } finally { Remove-Fixture @($root, $userHome, (Split-Path -Parent (Split-Path -Parent $copy))) }
  }
}
}
