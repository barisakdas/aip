#Requires -Version 5.1
<#
.SYNOPSIS
    B02-S1 T05/T06 guest run orchestrator (Windows 11 guest, elevated, network-denied).

.DESCRIPTION
    1. Verifies the transfer media against SHA256SUMS and the expected aip.exe hash.
    2. Records a read-only guest preflight: OS, adapters, IP configuration, firewall profiles,
       audit subcategories, Smart App Control state, Go absence and stored credential count.
    3. Starts Process Monitor, runs known-event controls (pre), the contract harness in all stdin
       modes with -FixtureDir <InputRoot>\fixtures (grammar and file cases), and the controls again
       (post), each as a separate powershell.exe process.
    4. Stops tracing and exports Procmon CSV plus Security events 4688/5156/5157/5152.
    5. Writes run-info.json and hashes.json into a new evidence directory.

    It never changes firewall, audit policy, registry or other settings. If the guest is not in the
    required state it stops before tracing with exit 3 and T05/T06 stay not_run. It does not decide
    T05/T06; Test-TraceResult.ps1 and owner review do.

    Expected transfer media layout under -InputRoot (scripts must run from <InputRoot>\scripts):
        aip.exe
        SHA256SUMS
        scripts\Invoke-AipContract.ps1
        scripts\Invoke-KnownEventControls.ps1
        scripts\Invoke-T05Run.ps1
        scripts\Test-TraceResult.ps1
        scripts\allowlist.json
        tools\Procmon64.exe
        fixtures\<14 harness input files, added and hash-pinned by New-TransferIso.ps1>

    Exit codes: 0 run completed (not a gate result); 1 a step failed or timed out;
    2 setup or input error; 3 guest not ready (preflight), tracing not started.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\Invoke-T05Run.ps1 -InputRoot D:\ -EvidenceRoot E:\ -ExpectedExeSha256 <64 lowercase hex>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InputRoot,
    [Parameter(Mandatory = $true)]
    [string]$EvidenceRoot,
    [string]$WorkRoot = 'C:\aip-work',
    [string]$ProcmonPath,
    # Required, no default: SHA-256 of the aip.exe build under test, 64 lowercase hex characters.
    [Parameter(Mandatory = $true)]
    [ValidatePattern('(?-i)^[0-9a-f]{64}\z')]
    [string]$ExpectedExeSha256,
    [ValidateRange(1000, 60000)]
    [int]$TimeoutMs = 5000,
    [ValidateRange(1, 10)]
    [int]$Repeat = 2,
    [ValidateRange(60, 14400)]
    [int]$StepTimeoutSeconds = 3600
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Backslash = [char]92
$script:Quote = [char]34
$script:CommandLog = $null
$script:ProcmonStarted = $false
$script:ProcmonProcess = $null
$script:ProcmonExe = $null
$script:OemEncoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)

$script:RequiredInputs = @(
    'aip.exe',
    'scripts/Invoke-AipContract.ps1',
    'scripts/Invoke-KnownEventControls.ps1',
    'scripts/Invoke-T05Run.ps1',
    'scripts/Test-TraceResult.ps1',
    'scripts/allowlist.json',
    'tools/Procmon64.exe',
    'fixtures/alias.yaml',
    'fixtures/candidate.yaml',
    'fixtures/check.yaml',
    'fixtures/config.md',
    'fixtures/config.yaml',
    'fixtures/dup.json',
    'fixtures/fresh.json',
    'fixtures/moved.json',
    'fixtures/noscope.json',
    'fixtures/schema.yaml',
    'fixtures/size.yaml',
    'fixtures/spec.yml',
    'fixtures/story.md',
    'fixtures/story.yaml'
)

# Locale-independent audit subcategory GUIDs.
$script:AuditSubcategories = [ordered]@{
    processCreation             = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    filteringPlatformConnection = '{0CCE9226-69AE-11D9-BED3-505054503030}'
    filteringPlatformPacketDrop = '{0CCE9225-69AE-11D9-BED3-505054503030}'
}

# ------------------------------------------------------------------ helpers

# Same quoting algorithm as Invoke-AipContract.ps1 (MSVCRT / CommandLineToArgvW rules).
function ConvertTo-CommandLineArgument {
    param([string]$Value)
    if ($Value.Length -gt 0 -and $Value.IndexOfAny([char[]](32, 9, 10, 11, 34)) -lt 0) { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($script:Quote)
    $slashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq $script:Backslash) { $slashes++; continue }
        if ($ch -eq $script:Quote) {
            [void]$sb.Append($script:Backslash, 2 * $slashes + 1)
        } elseif ($slashes -gt 0) {
            [void]$sb.Append($script:Backslash, $slashes)
        }
        [void]$sb.Append($ch)
        $slashes = 0
    }
    if ($slashes -gt 0) { [void]$sb.Append($script:Backslash, 2 * $slashes) }
    [void]$sb.Append($script:Quote)
    return $sb.ToString()
}

function Join-CommandLine {
    param([string[]]$ArgumentList)
    $parts = New-Object System.Collections.Generic.List[string]
    if ($null -ne $ArgumentList) {
        foreach ($a in $ArgumentList) { $parts.Add((ConvertTo-CommandLineArgument $a)) }
    }
    return [string]::Join(' ', $parts.ToArray())
}

function Get-Sha256Bytes {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { $Bytes = New-Object byte[] 0 }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
    } finally {
        $sha.Dispose()
    }
    return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Get-Sha256File {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-JsonFile {
    param([string]$Path, [object]$Value)
    [System.IO.File]::WriteAllText($Path, ((ConvertTo-Json -InputObject $Value -Depth 8) + "`n"), $script:Utf8)
}

function Get-PropertyValue {
    param([object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Write-CommandRecord {
    param([System.Collections.IDictionary]$Record)
    if ($null -ne $script:CommandLog) {
        [System.IO.File]::AppendAllText($script:CommandLog, ((ConvertTo-Json -InputObject $Record -Compress -Depth 5) + "`n"), $script:Utf8)
    }
}

function ConvertTo-Text {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { return '' }
    return $script:OemEncoding.GetString($Bytes)
}

# Runs a native process with redirected, closed stdin; records command, PID, window, exit and output
# hashes (not content) to commands.jsonl.
function Invoke-Native {
    param(
        [string]$Name,
        [string]$FilePath,
        [string[]]$ArgumentList,
        [int]$TimeoutSeconds = 300,
        [System.Collections.IDictionary]$Environment,
        [string]$StdoutPath,
        [string]$StderrPath
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = Join-CommandLine $ArgumentList
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($null -ne $Environment) {
        foreach ($key in $Environment.Keys) { $psi.EnvironmentVariables[$key] = [string]$Environment[$key] }
    }
    $out = New-Object System.IO.MemoryStream
    $err = New-Object System.IO.MemoryStream
    $timedOut = $false
    $exit = $null
    $start = [DateTime]::UtcNow
    $process = [System.Diagnostics.Process]::Start($psi)
    $processId = $process.Id
    try {
        $process.StandardInput.Close()
        $tasks = [System.Threading.Tasks.Task[]]@(
            $process.StandardOutput.BaseStream.CopyToAsync($out),
            $process.StandardError.BaseStream.CopyToAsync($err)
        )
        if ($process.WaitForExit($TimeoutSeconds * 1000)) {
            $exit = $process.ExitCode
        } else {
            $timedOut = $true
            try { $process.Kill() } catch { }
            [void]$process.WaitForExit(10000)
        }
        try { [void][System.Threading.Tasks.Task]::WaitAll($tasks, 30000) } catch { }
    } finally {
        $process.Dispose()
    }
    $end = [DateTime]::UtcNow
    $outBytes = $out.ToArray()
    $errBytes = $err.ToArray()
    if ($StdoutPath) { [System.IO.File]::WriteAllBytes($StdoutPath, $outBytes) }
    if ($StderrPath) { [System.IO.File]::WriteAllBytes($StderrPath, $errBytes) }
    Write-CommandRecord ([ordered]@{
            step         = $Name
            file         = $FilePath
            arguments    = $ArgumentList
            pid          = $processId
            utcStart     = $start.ToString('o')
            utcEnd       = $end.ToString('o')
            exit         = $exit
            timedOut     = $timedOut
            stdoutBytes  = $outBytes.Length
            stdoutSha256 = (Get-Sha256Bytes $outBytes)
            stderrBytes  = $errBytes.Length
            stderrSha256 = (Get-Sha256Bytes $errBytes)
        })
    return [pscustomobject]@{
        Name     = $Name
        Pid      = $processId
        Exit     = $exit
        TimedOut = $timedOut
        UtcStart = $start
        UtcEnd   = $end
        Stdout   = $outBytes
        Stderr   = $errBytes
    }
}

# ------------------------------------------------------------------ inputs and preflight

function Test-Inputs {
    param([string]$ScriptRoot)
    $reasons = New-Object System.Collections.Generic.List[string]
    $entries = New-Object System.Collections.Generic.List[object]
    $sumsPath = Join-Path $InputRoot 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        $reasons.Add('SHA256SUMS missing on transfer media')
    } else {
        foreach ($line in [System.IO.File]::ReadAllLines($sumsPath)) {
            if ($line.Trim().Length -eq 0) { continue }
            $m = [regex]::Match($line, '^([0-9a-fA-F]{64})  (.+)$')
            if (-not $m.Success) { $reasons.Add('malformed SHA256SUMS line'); continue }
            $relative = $m.Groups[2].Value
            $expected = $m.Groups[1].Value.ToLowerInvariant()
            $path = Join-Path $InputRoot ($relative.Replace('/', '\'))
            $actual = $null
            if (Test-Path -LiteralPath $path -PathType Leaf) { $actual = Get-Sha256File $path }
            $match = ($actual -eq $expected)
            if (-not $match) { $reasons.Add("hash mismatch or missing: $relative") }
            $entries.Add([ordered]@{ path = $relative; expected = $expected; actual = $actual; match = $match })
        }
    }
    foreach ($required in $script:RequiredInputs) {
        $listed = $false
        foreach ($e in $entries) { if ($e.path -eq $required) { $listed = $true } }
        if (-not $listed) { $reasons.Add("required input not listed in SHA256SUMS: $required") }
    }
    $exePath = Join-Path $InputRoot 'aip.exe'
    $exeHash = $null
    if (Test-Path -LiteralPath $exePath -PathType Leaf) { $exeHash = Get-Sha256File $exePath }
    if ($exeHash -ne $ExpectedExeSha256) { $reasons.Add('aip.exe hash does not match the expected aip.exe hash') }
    $expectedScriptRoot = [System.IO.Path]::GetFullPath((Join-Path $InputRoot 'scripts')).TrimEnd($script:Backslash)
    $actualScriptRoot = [System.IO.Path]::GetFullPath($ScriptRoot).TrimEnd($script:Backslash)
    if (-not ($expectedScriptRoot -ieq $actualScriptRoot)) { $reasons.Add('orchestrator is not running from the verified transfer media scripts directory') }
    return [ordered]@{
        format            = 'aip-b02-t05-inputs-1'
        inputRoot         = $InputRoot
        expectedExeSha256 = $ExpectedExeSha256
        actualExeSha256   = $exeHash
        entries           = $entries.ToArray()
        ok                = ($reasons.Count -eq 0)
        reasons           = $reasons.ToArray()
    }
}

function Get-AuditSetting {
    param([string]$Key, [string]$Guid)
    $auditpol = Join-Path $env:SystemRoot 'System32\auditpol.exe'
    $r = Invoke-Native -Name ('auditpol-' + $Key) -FilePath $auditpol -ArgumentList @('/get', ('/subcategory:' + $Guid), '/r') -TimeoutSeconds 60
    if ($r.Exit -ne 0) { return $null }
    $lines = @((ConvertTo-Text $r.Stdout) -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
    if ($lines.Count -lt 2) { return $null }
    $row = @($lines | ConvertFrom-Csv) | Select-Object -First 1
    return Get-PropertyValue $row 'Inclusion Setting'
}

function Get-Preflight {
    $reasons = New-Object System.Collections.Generic.List[string]

    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = [ordered]@{
        productName    = (Get-PropertyValue $cv 'ProductName')
        editionId      = (Get-PropertyValue $cv 'EditionID')
        displayVersion = (Get-PropertyValue $cv 'DisplayVersion')
        currentBuild   = (Get-PropertyValue $cv 'CurrentBuild')
        ubr            = (Get-PropertyValue $cv 'UBR')
        architecture   = $env:PROCESSOR_ARCHITECTURE
    }

    $adapters = @(Get-NetAdapter | ForEach-Object {
            [ordered]@{ name = [string]$_.Name; description = [string]$_.InterfaceDescription; status = [string]$_.Status }
        })

    $ipConfig = @(Get-NetIPConfiguration | ForEach-Object {
            $cfg = $_
            $v4 = @(Get-PropertyValue $cfg 'IPv4Address' | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.IPAddress })
            $gw4 = @(Get-PropertyValue $cfg 'IPv4DefaultGateway' | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.NextHop })
            $gw6 = @(Get-PropertyValue $cfg 'IPv6DefaultGateway' | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.NextHop })
            $dns = @(Get-PropertyValue $cfg 'DNSServer' | Where-Object { $null -ne $_ } | ForEach-Object { @($_.ServerAddresses) } | ForEach-Object { [string]$_ })
            [ordered]@{
                interface          = [string]$cfg.InterfaceAlias
                ipv4               = $v4
                ipv4DefaultGateway = $gw4
                ipv6DefaultGateway = $gw6
                dnsServers         = $dns
            }
        })
    foreach ($c in $ipConfig) {
        if ($c.ipv4DefaultGateway.Count -gt 0 -or $c.ipv6DefaultGateway.Count -gt 0) {
            $reasons.Add("default gateway present on $($c.interface)")
        }
    }

    $firewall = @(Get-NetFirewallProfile | ForEach-Object {
            [ordered]@{
                name            = [string]$_.Name
                enabled         = [string]$_.Enabled
                defaultInbound  = [string]$_.DefaultInboundAction
                defaultOutbound = [string]$_.DefaultOutboundAction
                logBlocked      = [string]$_.LogBlocked
            }
        })
    if ($firewall.Count -eq 0) { $reasons.Add('no firewall profiles returned') }
    foreach ($p in $firewall) {
        if ($p.enabled -ne 'True' -or $p.defaultOutbound -ne 'Block') {
            $reasons.Add("firewall profile $($p.name) is not enabled with default outbound Block")
        }
    }

    $audit = [ordered]@{}
    foreach ($key in @($script:AuditSubcategories.Keys)) {
        $audit[$key] = Get-AuditSetting -Key $key -Guid $script:AuditSubcategories[$key]
    }
    if (-not ([string]$audit['processCreation'] -like '*Success*')) { $reasons.Add('Process Creation success auditing is not enabled') }
    if (-not ([string]$audit['filteringPlatformConnection'] -like '*Failure*')) { $reasons.Add('Filtering Platform Connection failure auditing is not enabled') }
    if (-not ([string]$audit['filteringPlatformPacketDrop'] -like '*Failure*')) { $reasons.Add('Filtering Platform Packet Drop failure auditing is not enabled') }

    $auditPolicyKey = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue
    $ciPolicyKey = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
    $sacState = Get-PropertyValue $ciPolicyKey 'VerifiedAndReputablePolicyState'
    if ($sacState -eq 1) { $reasons.Add('Smart App Control is on; owner decision required') }

    $goCommand = Get-Command -Name 'go' -CommandType Application -ErrorAction SilentlyContinue
    $goDirs = @(@((Join-Path $env:ProgramFiles 'Go'), (Join-Path $env:SystemDrive 'Go')) | Where-Object { Test-Path -LiteralPath $_ })
    $goEnv = @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GO*' } | ForEach-Object { $_.Name })
    $goAbsent = ($null -eq $goCommand -and $goDirs.Count -eq 0 -and $goEnv.Count -eq 0)
    if (-not $goAbsent) { $reasons.Add('Go toolchain or GO* environment present') }

    # Only the count of stored credential targets is recorded, never their names.
    $cmdkey = Invoke-Native -Name 'cmdkey-list' -FilePath (Join-Path $env:SystemRoot 'System32\cmdkey.exe') -ArgumentList @('/list') -TimeoutSeconds 60
    $credentialTargets = @((ConvertTo-Text $cmdkey.Stdout) -split "`r?`n" | Where-Object { $_ -match '^\s*Target:' }).Count
    if ($cmdkey.Exit -ne 0) { $reasons.Add('cmdkey /list failed') }
    if ($credentialTargets -ne 0) { $reasons.Add('stored credentials present') }

    return [ordered]@{
        format                     = 'aip-b02-t05-preflight-1'
        utc                        = [DateTime]::UtcNow.ToString('o')
        os                         = $os
        psVersion                  = $PSVersionTable.PSVersion.ToString()
        clrVersion                 = [string]$PSVersionTable.CLRVersion
        adapters                   = $adapters
        ipConfiguration            = $ipConfig
        firewallProfiles           = $firewall
        auditInclusionSettings     = $audit
        processCreationIncludesCmd = (Get-PropertyValue $auditPolicyKey 'ProcessCreationIncludeCmdLine_Enabled')
        smartAppControlState       = $sacState
        goAbsent                   = $goAbsent
        goDirectories              = $goDirs
        goEnvironmentNames         = $goEnv
        credentialTargets          = $credentialTargets
        ready                      = ($reasons.Count -eq 0)
        reasons                    = $reasons.ToArray()
        note                       = 'Read-only observations. Settings are never changed by this script. English guest locale assumed for auditpol/cmdkey parsing.'
    }
}

# ------------------------------------------------------------------ security events

function ConvertFrom-HexPid {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return '' }
    if ($Value.StartsWith('0x', [StringComparison]::OrdinalIgnoreCase)) { return [string][Convert]::ToInt64($Value.Substring(2), 16) }
    return $Value
}

function Get-MapValue {
    param([hashtable]$Map, [string]$Key)
    if ($Map.ContainsKey($Key)) { return [string]$Map[$Key] }
    return ''
}

function Export-SecurityEvents {
    param([datetime]$StartUtc, [string]$CsvPath)
    $columns = @('TimeCreatedUtc', 'EventId', 'SubjectPid', 'NewPid', 'Image', 'ParentImage', 'DestAddress', 'DestPort', 'Protocol', 'Direction')
    $rows = New-Object System.Collections.Generic.List[object]
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = @(4688, 5156, 5157, 5152); StartTime = $StartUtc.ToLocalTime() } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $data = @{}
        foreach ($node in $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
            $data[$node.GetAttribute('Name')] = $node.InnerText
        }
        $row = [ordered]@{}
        foreach ($c in $columns) { $row[$c] = '' }
        $row['TimeCreatedUtc'] = $e.TimeCreated.ToUniversalTime().ToString('o')
        $row['EventId'] = [string]$e.Id
        if ($e.Id -eq 4688) {
            $row['SubjectPid'] = ConvertFrom-HexPid (Get-MapValue $data 'ProcessId')
            $row['NewPid'] = ConvertFrom-HexPid (Get-MapValue $data 'NewProcessId')
            $row['Image'] = Get-MapValue $data 'NewProcessName'
            $row['ParentImage'] = Get-MapValue $data 'ParentProcessName'
        } else {
            $row['SubjectPid'] = Get-MapValue $data 'ProcessID'
            $row['Image'] = Get-MapValue $data 'Application'
            $row['DestAddress'] = Get-MapValue $data 'DestAddress'
            $row['DestPort'] = Get-MapValue $data 'DestPort'
            $row['Protocol'] = Get-MapValue $data 'Protocol'
            $row['Direction'] = Get-MapValue $data 'Direction'
        }
        $rows.Add([pscustomobject]$row)
    }
    if ($rows.Count -gt 0) {
        $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    } else {
        $header = ($columns | ForEach-Object { '"' + $_ + '"' }) -join ','
        [System.IO.File]::WriteAllText($CsvPath, $header + "`r`n", $script:Utf8)
    }
    return $rows.Count
}

# ------------------------------------------------------------------ run

function Invoke-Run {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated guest administrator PowerShell; this script does not elevate itself.'
    }
    foreach ($root in @($InputRoot, $EvidenceRoot, $WorkRoot)) {
        if (-not [System.IO.Path]::IsPathRooted($root)) { throw "Path must be absolute: $root" }
    }
    if (-not (Test-Path -LiteralPath $InputRoot -PathType Container)) { throw 'InputRoot does not exist.' }
    if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) { throw 'EvidenceRoot does not exist.' }
    $script:ProcmonExe = if ($ProcmonPath) { $ProcmonPath } else { Join-Path $InputRoot 'tools\Procmon64.exe' }

    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd\THHmmss\Z')
    $runDir = Join-Path $EvidenceRoot ('t05-' + $stamp)
    $workDir = Join-Path $WorkRoot $stamp
    if (Test-Path -LiteralPath $runDir) { throw "Evidence directory already exists: $runDir" }
    if (Test-Path -LiteralPath $workDir) { throw "Work directory already exists: $workDir" }
    [void](New-Item -ItemType Directory -Path $runDir)
    [void](New-Item -ItemType Directory -Path $workDir)
    $tmpDir = Join-Path $workDir 'tmp'
    [void](New-Item -ItemType Directory -Path $tmpDir)
    $stepsDir = Join-Path $runDir 'steps'
    [void](New-Item -ItemType Directory -Path $stepsDir)
    $script:CommandLog = Join-Path $runDir 'commands.jsonl'

    $inputs = Test-Inputs -ScriptRoot $PSScriptRoot
    Write-JsonFile (Join-Path $runDir 'inputs.json') $inputs
    if (-not $inputs.ok) {
        Write-Host 'Input verification failed; tracing not started. T05/T06 remain not_run.'
        return 2
    }

    $preflight = Get-Preflight
    Write-JsonFile (Join-Path $runDir 'preflight.json') $preflight
    if (-not $preflight.ready) {
        Write-Host 'Guest not ready (see preflight.json); tracing not started. T05/T06 remain not_run.'
        return 3
    }

    $exePath = Join-Path $InputRoot 'aip.exe'
    $runStart = [DateTime]::UtcNow
    $pml = Join-Path $runDir 'run.pml'
    $procmonArguments = Join-CommandLine @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', $pml)
    $script:ProcmonProcess = Start-Process -FilePath $script:ProcmonExe -ArgumentList $procmonArguments -PassThru
    $script:ProcmonStarted = $true
    Write-CommandRecord ([ordered]@{ step = 'procmon-start'; file = $script:ProcmonExe; arguments = $procmonArguments; pid = $script:ProcmonProcess.Id; utcStart = [DateTime]::UtcNow.ToString('o') })
    $idle = Invoke-Native -Name 'procmon-wait-for-idle' -FilePath $script:ProcmonExe -ArgumentList @('/WaitForIdle') -TimeoutSeconds 300
    if ($idle.TimedOut) { throw 'Procmon did not report ready within 300 seconds.' }

    $psExe = Join-Path $PSHOME 'powershell.exe'
    $common = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File')
    $controlsScript = Join-Path $PSScriptRoot 'Invoke-KnownEventControls.ps1'
    $harnessScript = Join-Path $PSScriptRoot 'Invoke-AipContract.ps1'
    $controlsFile = Join-Path $runDir 'controls.jsonl'
    $stepEnvironment = [ordered]@{ TEMP = $tmpDir; TMP = $tmpDir }
    $steps = New-Object System.Collections.Generic.List[object]

    $preArgs = [string[]]($common + @($controlsScript, '-Phase', 'pre', '-OutFile', $controlsFile, '-WorkDir', $workDir))
    $steps.Add((Invoke-Native -Name 'controls-pre' -FilePath $psExe -ArgumentList $preArgs -TimeoutSeconds 300 -Environment $stepEnvironment -StdoutPath (Join-Path $stepsDir 'controls-pre.stdout.txt') -StderrPath (Join-Path $stepsDir 'controls-pre.stderr.txt')))

    $harnessArgs = [string[]]($common + @($harnessScript, '-Exe', $exePath, '-StdinMode', 'All', '-OutDir', (Join-Path $runDir 'harness'), '-FixtureDir', (Join-Path $InputRoot 'fixtures'), '-TimeoutMs', [string]$TimeoutMs, '-Repeat', [string]$Repeat))
    $steps.Add((Invoke-Native -Name 'harness' -FilePath $psExe -ArgumentList $harnessArgs -TimeoutSeconds $StepTimeoutSeconds -Environment $stepEnvironment -StdoutPath (Join-Path $stepsDir 'harness.stdout.txt') -StderrPath (Join-Path $stepsDir 'harness.stderr.txt')))

    $postArgs = [string[]]($common + @($controlsScript, '-Phase', 'post', '-OutFile', $controlsFile, '-WorkDir', $workDir))
    $steps.Add((Invoke-Native -Name 'controls-post' -FilePath $psExe -ArgumentList $postArgs -TimeoutSeconds 300 -Environment $stepEnvironment -StdoutPath (Join-Path $stepsDir 'controls-post.stdout.txt') -StderrPath (Join-Path $stepsDir 'controls-post.stderr.txt')))

    $terminate = Invoke-Native -Name 'procmon-terminate' -FilePath $script:ProcmonExe -ArgumentList @('/Terminate') -TimeoutSeconds 600
    if (-not $script:ProcmonProcess.WaitForExit(600000)) { throw 'Procmon capture process did not exit after /Terminate.' }
    $script:ProcmonStarted = $false
    $runEnd = [DateTime]::UtcNow

    $csv = Join-Path $runDir 'run.csv'
    $export = Invoke-Native -Name 'procmon-export-csv' -FilePath $script:ProcmonExe -ArgumentList @('/Quiet', '/OpenLog', $pml, '/SaveAs', $csv) -TimeoutSeconds 3600

    $query = "*[System[TimeCreated[@SystemTime>='" + $runStart.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") + "']]]"
    $evtx = Invoke-Native -Name 'security-export-evtx' -FilePath (Join-Path $env:SystemRoot 'System32\wevtutil.exe') -ArgumentList @('epl', 'Security', (Join-Path $runDir 'security.evtx'), ('/q:' + $query)) -TimeoutSeconds 600
    $securityRows = Export-SecurityEvents -StartUtc $runStart -CsvPath (Join-Path $runDir 'security.csv')

    $procmonItem = Get-Item -LiteralPath $script:ProcmonExe
    $stepRecords = @($steps | ForEach-Object {
            [ordered]@{
                name     = $_.Name
                pid      = $_.Pid
                exit     = $_.Exit
                timedOut = $_.TimedOut
                utcStart = $_.UtcStart.ToString('o')
                utcEnd   = $_.UtcEnd.ToString('o')
            }
        })
    Write-JsonFile (Join-Path $runDir 'run-info.json') ([ordered]@{
            format                = 'aip-b02-t05-run-1'
            stamp                 = $stamp
            utcStart              = $runStart.ToString('o')
            utcEnd                = $runEnd.ToString('o')
            inputRoot             = $InputRoot
            imagePath             = $exePath
            workDir               = $workDir
            tmpDir                = $tmpDir
            systemRoot            = $env:SystemRoot
            procmon               = [ordered]@{
                path        = $script:ProcmonExe
                fileVersion = $procmonItem.VersionInfo.FileVersion
                sha256      = (Get-Sha256File $script:ProcmonExe)
            }
            steps                 = $stepRecords
            procmonTerminateExit  = $terminate.Exit
            procmonExportExit     = $export.Exit
            procmonExportTimedOut = $export.TimedOut
            securityExportExit    = $evtx.Exit
            securityEventRows     = $securityRows
            timeoutMs             = $TimeoutMs
            repeat                = $Repeat
            note                  = 'Run record only. T05/T06 dispositions come from Test-TraceResult.ps1 and owner review.'
        })

    $hashes = @(Get-ChildItem -LiteralPath $runDir -Recurse -File | Where-Object { $_.Name -ne 'hashes.json' } | Sort-Object FullName | ForEach-Object {
            [ordered]@{
                path   = $_.FullName.Substring($runDir.Length).TrimStart($script:Backslash)
                bytes  = $_.Length
                sha256 = (Get-Sha256File $_.FullName)
            }
        })
    Write-JsonFile (Join-Path $runDir 'hashes.json') $hashes

    $failedSteps = @($steps | Where-Object { $_.TimedOut -or $_.Exit -ne 0 })
    $ok = ($failedSteps.Count -eq 0 -and $export.Exit -eq 0 -and -not $export.TimedOut -and $evtx.Exit -eq 0)
    Write-Host ("Run directory: {0}" -f $runDir)
    Write-Host ("Next (analysis, read-only): powershell.exe -NoProfile -ExecutionPolicy Bypass -File {0} -RunDir {1}" -f (Join-Path $PSScriptRoot 'Test-TraceResult.ps1'), $runDir)
    if ($ok) { return 0 }
    Write-Host 'One or more steps failed or timed out; see commands.jsonl and steps\.'
    return 1
}

$exitCode = 2
try {
    $exitCode = Invoke-Run
} catch {
    [Console]::Error.WriteLine('aip-t05-run: error: ' + $_.Exception.Message)
    $exitCode = 2
} finally {
    if ($script:ProcmonStarted -and $null -ne $script:ProcmonExe) {
        try { [void](Invoke-Native -Name 'procmon-terminate-cleanup' -FilePath $script:ProcmonExe -ArgumentList @('/Terminate') -TimeoutSeconds 600) } catch { }
    }
}
exit $exitCode
