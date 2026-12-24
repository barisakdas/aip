#Requires -Version 5.1
<#
.SYNOPSIS
    B02-S1 T05/T06 contract harness: Windows PowerShell 5.1 port of scripts/cli-foundation/smoke.py.

.DESCRIPTION
    Runs the IC-02 subprocess contract cases against one absolute aip executable and asserts exact
    stdout/stderr bytes, exit codes and repeat determinism. The full case set runs in three stdin
    modes (Data, Eof, OpenUnused) and two directory states (empty, malformed .ai/config.yaml).

    Contract: ic02-cli-4 (IC-02 revision 3). This is a case-for-case port of smoke.py suite():
    139 argument-grammar checks (help, version, command help, exit 2 and exit 3) and 82 file-based
    checks (48 validate, 24 resume check, 10 validate --project; exits 0 and 4), 221 checks per
    suite in all. The project rows P01-P05 (valid, config missing, junction skipped, legacy story
    unsupported-version, depth limit) run in trees built in the suite directory from the pinned
    fixtures, each with a .git directory at its root; the printed root is checked against the
    tree's long-name path.

    File cases need -FixtureDir: an absolute directory holding the 14 input files that smoke.py
    writes into its SECRET-inputs directory (committed byte-exact under vm\fixtures, shipped on the
    transfer ISO under fixtures\). Each file must match the SHA-256 pinned in this script, or the
    run stops with a setup error. Every suite copies them into <suite dir>\SECRET-inputs, adds the
    folder.md and folder.json directories, and runs aip with the same relative paths as smoke.py.
    Without -FixtureDir only the 139 grammar checks run; the harness then prints that the file
    cases were skipped and records fileCases "skipped" in summary.json. Skipped is never passed.

    Scope: T05/T06 verification support only. smoke.py stays the reference harness and is not
    replaced. This script loads no modules, compiles nothing, uses no network and changes no system
    settings. Passing it is not T05 evidence; tracing is handled by Invoke-T05Run.ps1.

    Stdin bytes: the harness switches its own Console.InputEncoding to BOM-less UTF-8 (restored on
    exit) so .NET Framework does not write a preamble into child stdin, then proves the delivered
    bytes per mode with a built-in powershell.exe probe before any contract case runs.

    Not covered: starting the child with no stdin handle at all (needs native CreateProcess).

    Exit codes: 0 all checks passed; 1 at least one check failed; 2 harness setup error.

.EXAMPLE
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File Invoke-AipContract.ps1 -SelfTest

.EXAMPLE
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File Invoke-AipContract.ps1 -Exe D:\aip.exe -OutDir E:\run\harness -FixtureDir D:\fixtures
#>
[CmdletBinding()]
param(
    [string]$Exe,
    [ValidateSet('Data', 'Eof', 'OpenUnused', 'All')]
    [string]$StdinMode = 'All',
    [string]$OutDir,
    [ValidateRange(1000, 60000)]
    [int]$TimeoutMs = 5000,
    [ValidateRange(1, 10)]
    [int]$Repeat = 2,
    [switch]$SelfTest,
    [switch]$EmitManifest,
    [string]$FixtureDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:HarnessPath = $PSCommandPath
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Empty = New-Object byte[] 0
$script:Backslash = [char]92
$script:Quote = [char]34
$script:StdinData = $script:Utf8.GetBytes('ignored stdin')
$script:Cases = New-Object System.Collections.Generic.List[object]
$script:Log = $null
$script:ExePath = $null
$script:WorkRoot = $null
$script:SelfTestFailures = 0
$script:OriginalInputEncoding = $null
$script:OriginalInputCodePage = $null
$script:OriginalPreambleBytes = $null

# Same filter as smoke.py: only these variables are inherited; PATH is emptied.
$script:ChildEnvironment = [ordered]@{}
foreach ($name in @('SYSTEMROOT', 'WINDIR', 'TMP', 'TEMP', 'TMPDIR')) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($null -ne $value) { $script:ChildEnvironment[$name] = $value }
}
$script:ChildEnvironment['PATH'] = ''
$script:ChildEnvironment['LANG'] = 'C'
$script:ChildEnvironment['LC_ALL'] = 'C'
$script:ChildEnvironment['TERM'] = 'dumb'

$script:ErrorSpec = @{
    2 = @{ Code = 'invalid_invocation'; Message = 'Invalid invocation.'; Hint = 'Run aip help.' }
    3 = @{ Code = 'command_unavailable'; Message = 'Command is unavailable in this scaffold.'; Hint = 'Implemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change.' }
    4 = @{ Code = 'validation_failed'; Message = 'Input was rejected.'; Hint = 'Fix the reported diagnostics.' }
}

# smoke.py inputs, byte-exact (committed under vm\fixtures, shipped under fixtures\ on the ISO).
# New-TransferIso.ps1 pins the same table; a mismatch anywhere stops the run as a setup error.
$script:FixtureSha256 = [ordered]@{
    'alias.yaml'     = '15b247b21952c9b2d55e516e0695712fe1393fed2af4695d47bfecf77c7b5ff1'
    'candidate.yaml' = 'aac50c413bb4696846c409fb45e8d15564a90d55b2d0b4e80729b3dbea7ae507'
    'check.yaml'     = '7949ec95b977c4db5d4e75effebb0625aedfb3deb2b9980ffcf135b1cfc243a2'
    'config.md'      = 'e14f827a3075be0cb8444b69cf3b4b7261dec546e915fcafcd09772254f63c63'
    'config.yaml'    = '804760c64e689bdca6af59c5ac58082f4c245e2270bdcea946c0caa3ff521fd9'
    'dup.json'       = '59976bf579851cfa4f45cf5513e2f6f2fe643f419ce09956d8c327e58c248493'
    'fresh.json'     = '5c36178e3cf0ecba601a7118caf7f3ecc97ec1d725e41c88784ecee8274b17c4'
    'moved.json'     = 'e70dadbd0c87b509f7bac87169c9f30b5956285f0e4a95da5c176e271b696dd5'
    'noscope.json'   = '254650ad5de1006034817a60502a7480368b79ba0d56c293ff17569190d5ce8e'
    'schema.yaml'    = 'c428fb37db8ce2bf8bd5d34731dd5b3657ab4f821e1b64aed84bb7cb639559ef'
    'size.yaml'      = '28a059b7b5d0d7eba6bcf20f538d03c2f749b5eca301b22836cd2f572de3ce1a'
    'spec.yml'       = '50e348945546ee308f2461a0aa6b520d74e71e79ca2554d8e27240c05b5fe10f'
    'story.md'       = 'e520bb59e8455fd2d5a8e5c3d2fc35bd45482d1faf49ff595213459346420678'
    'story.yaml'     = '513a0f92dc344d2bf58c7a4a696de1a0fd7b3229c1fceb86d5107380f5efb07d'
}
$script:FixtureSubdir = 'SECRET-inputs'
$script:FixtureFolders = @('folder.md', 'folder.json')
$script:FileCasesPerSuite = 82
$script:ProjectCasesPerSuite = 10
$script:RootToken = '<ROOT>'
$script:ProjectTrees = @('proj-valid', 'proj-missing', 'proj-junction', 'proj-legacy', 'proj-deep')
$script:FileCasesEnabled = $false
$script:FixtureSource = $null
$script:SecretMarker = 'SECRET'
$script:Latin1 = [System.Text.Encoding]::GetEncoding(28591)

# ------------------------------------------------------------------ byte and text helpers

function Get-Utf8Bytes {
    param([string]$Text)
    return , $script:Utf8.GetBytes($Text)
}

function ConvertTo-Hex {
    param([byte[]]$Bytes)
    $sb = New-Object System.Text.StringBuilder
    if ($null -ne $Bytes) {
        foreach ($b in $Bytes) { [void]$sb.Append($b.ToString('x2')) }
    }
    return $sb.ToString()
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { $Bytes = $script:Empty }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ConvertTo-Hex ($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Get-HexPrefix {
    param([byte[]]$Bytes, [int]$Limit = 256)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    $count = [Math]::Min($Bytes.Length, $Limit)
    $slice = New-Object byte[] $count
    [Array]::Copy($Bytes, $slice, $count)
    return ConvertTo-Hex $slice
}

function Test-BytesEqual {
    param([byte[]]$Left, [byte[]]$Right)
    if ($null -eq $Left) { $Left = $script:Empty }
    if ($null -eq $Right) { $Right = $script:Empty }
    if ($Left.Length -ne $Right.Length) { return $false }
    for ($i = 0; $i -lt $Left.Length; $i++) {
        if ($Left[$i] -ne $Right[$i]) { return $false }
    }
    return $true
}

function Test-StringArrayEqual {
    param([string[]]$Left, [string[]]$Right)
    if ($null -eq $Left) { $Left = [string[]]@() }
    if ($null -eq $Right) { $Right = [string[]]@() }
    if ($Left.Length -ne $Right.Length) { return $false }
    for ($i = 0; $i -lt $Left.Length; $i++) {
        if (-not ($Left[$i] -ceq $Right[$i])) { return $false }
    }
    return $true
}

# ------------------------------------------------------------------ command line quoting

# MSVCRT / CommandLineToArgvW quoting. .NET Framework only offers ProcessStartInfo.Arguments as one
# string, so each argument is quoted here. Go's Windows argv splitting follows the same rules.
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

# Self-test oracle: mirrors Go's Windows argv splitting (os readNextArg), including the
# "prior to 2008" double-double-quote rule. Used only by -SelfTest.
function ConvertFrom-CommandLineGo {
    param([string]$CommandLine)
    $result = New-Object System.Collections.Generic.List[string]
    $i = 0
    $n = $CommandLine.Length
    while ($i -lt $n) {
        $c = $CommandLine[$i]
        if ($c -eq ' ' -or $c -eq "`t") { $i++; continue }
        $sb = New-Object System.Text.StringBuilder
        $inQuote = $false
        $slashes = 0
        while ($i -lt $n) {
            $c = $CommandLine[$i]
            if (($c -eq ' ' -or $c -eq "`t") -and -not $inQuote) { break }
            if ($c -eq $script:Backslash) { $slashes++; $i++; continue }
            if ($c -eq $script:Quote) {
                [void]$sb.Append($script:Backslash, [int][Math]::Floor($slashes / 2))
                if ($slashes % 2 -eq 0) {
                    if ($inQuote -and ($i + 1) -lt $n -and $CommandLine[$i + 1] -eq $script:Quote) {
                        [void]$sb.Append($script:Quote)
                        $i++
                    }
                    $inQuote = -not $inQuote
                } else {
                    [void]$sb.Append($script:Quote)
                }
                $slashes = 0
                $i++
                continue
            }
            if ($slashes -gt 0) { [void]$sb.Append($script:Backslash, $slashes); $slashes = 0 }
            [void]$sb.Append($c)
            $i++
        }
        if ($slashes -gt 0) { [void]$sb.Append($script:Backslash, $slashes) }
        $result.Add($sb.ToString())
    }
    return , $result.ToArray()
}

# ------------------------------------------------------------------ expected wire bytes

# Go encoding/json string escaping (default HTML escaping, Go 1.22+ \b and \f).
function ConvertTo-GoJsonString {
    param([string]$Value)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($script:Quote)
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($code -eq 34) { [void]$sb.Append('\"') }
        elseif ($code -eq 92) { [void]$sb.Append('\\') }
        elseif ($code -eq 10) { [void]$sb.Append('\n') }
        elseif ($code -eq 13) { [void]$sb.Append('\r') }
        elseif ($code -eq 9) { [void]$sb.Append('\t') }
        elseif ($code -eq 8) { [void]$sb.Append('\b') }
        elseif ($code -eq 12) { [void]$sb.Append('\f') }
        elseif ($code -lt 32 -or $code -eq 60 -or $code -eq 62 -or $code -eq 38 -or $code -eq 0x2028 -or $code -eq 0x2029) {
            [void]$sb.Append(('\u{0:x4}' -f $code))
        } else {
            [void]$sb.Append($ch)
        }
    }
    [void]$sb.Append($script:Quote)
    return $sb.ToString()
}

function New-Envelope {
    param([object]$Command, [object]$DataJson, [object]$ErrorJson)
    $commandJson = if ($null -eq $Command) { 'null' } else { ConvertTo-GoJsonString ([string]$Command) }
    $ok = if ($null -eq $ErrorJson) { 'true' } else { 'false' }
    $data = if ($null -eq $DataJson) { 'null' } else { [string]$DataJson }
    $err = if ($null -eq $ErrorJson) { 'null' } else { [string]$ErrorJson }
    return '{"cliContract":"ic02-cli-4","command":' + $commandJson + ',"ok":' + $ok + ',"data":' + $data + ',"error":' + $err + '}' + "`n"
}

function New-HelpData {
    param([string]$Topic, [string]$Text)
    return '{"topic":' + (ConvertTo-GoJsonString $Topic) + ',"text":' + (ConvertTo-GoJsonString $Text) + '}'
}

function New-ErrorJson {
    param([int]$Code)
    $spec = $script:ErrorSpec[$Code]
    return '{"code":' + (ConvertTo-GoJsonString $spec.Code) + ',"message":' + (ConvertTo-GoJsonString $spec.Message) + ',"hint":' + (ConvertTo-GoJsonString $spec.Hint) + '}'
}

# Mirrors smoke.py check(): codes 0 and 4 expect stdout and empty stderr (code 4 carries the
# validation_failed error beside the data in JSON mode); codes 2 and 3 expect empty stdout and the
# text or JSON error on stderr.
function Add-Check {
    param(
        [string]$Category,
        [string[]]$ArgumentList,
        [int]$Code,
        [object]$Command,
        [object]$DataJson,
        [object]$Text,
        [switch]$AsJson,
        [string]$Cwd = ''
    )
    if ($null -eq $ArgumentList) { $ArgumentList = [string[]]@() }
    if ($Code -eq 0) {
        if ($AsJson) { $stdout = Get-Utf8Bytes (New-Envelope $Command $DataJson $null) }
        else { $stdout = Get-Utf8Bytes ([string]$Text) }
        $stderr = $script:Empty
    } elseif ($Code -eq 4) {
        if ($AsJson) { $stdout = Get-Utf8Bytes (New-Envelope $Command $DataJson (New-ErrorJson 4)) }
        else { $stdout = Get-Utf8Bytes ([string]$Text) }
        $stderr = $script:Empty
    } else {
        $spec = $script:ErrorSpec[$Code]
        if ($AsJson) {
            $stderr = Get-Utf8Bytes (New-Envelope $Command $null (New-ErrorJson $Code))
        } else {
            $stderr = Get-Utf8Bytes ('aip: ' + $spec.Code + ': ' + $spec.Message + "`n" + $spec.Hint + "`n")
        }
        $stdout = $script:Empty
    }
    $script:Cases.Add([pscustomobject]@{
            Id        = ('c{0:d3}' -f ($script:Cases.Count + 1))
            Category  = $Category
            Arguments = [string[]]$ArgumentList
            Exit      = $Code
            Stdout    = $stdout
            Stderr    = $stderr
            # Project cases run in <suite dir>\<Cwd>; their stdout holds the root token, replaced
            # per suite by the tree's canonical path (raw in text, JSON-escaped in JSON).
            Cwd       = $Cwd
            Json      = [bool]$AsJson
        })
}

# Case-for-case port of the argument-grammar part of suite() in scripts/cli-foundation/smoke.py
# (139 checks per suite); the file-based cases are in Initialize-FileCases below.
function Initialize-Cases {
    $root = "AIP CLI`nUsage: aip [--json] <command>`nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change`nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/<changeId>/); no Core lifecycle or closure; a local gate pass is never authority.`n"
    $helpText = "Usage: aip [--json] help [help|version]`nShow scaffold help; no project access.`n"
    $versionHelp = "Usage: aip [--json] version`nShow development label; no protocol compatibility claim.`n"
    $validateHelp = "Usage: aip [--json] validate [--] <file.md|file.yaml|file.yml>`n       aip [--json] validate --project`nValidate one local artifact, or the project found from the current directory, against the embedded Accepted S6 catalog; structural-only coverage, references not resolved.`n"
    $resumeHelp = "Usage: aip [--json] resume check [--] <snapshot.json>`nCheck one supplied resume snapshot for consistency; never authorizes a resume.`n"
    $versionText = "aip dev-scaffold`n"
    $rootData = New-HelpData 'root' $root
    $helpData = New-HelpData 'help' $helpText
    $versionHelpData = New-HelpData 'version' $versionHelp
    $validateHelpData = New-HelpData 'validate' $validateHelp
    $resumeHelpData = New-HelpData 'resume' $resumeHelp
    $versionData = '{"name":"aip","version":"dev-scaffold","coverage":"scaffold-only"}'

    $successes = New-Object System.Collections.Generic.List[object]
    $successes.Add([pscustomobject]@{ A = [string[]]@(); Command = 'help'; Data = $rootData; Text = $root })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help'); Command = 'help'; Data = $rootData; Text = $root })
    $successes.Add([pscustomobject]@{ A = [string[]]@('--help'); Command = 'help'; Data = $rootData; Text = $root })
    $successes.Add([pscustomobject]@{ A = [string[]]@('version'); Command = 'version'; Data = $versionData; Text = $versionText })
    $successes.Add([pscustomobject]@{ A = [string[]]@('--version'); Command = 'version'; Data = $versionData; Text = $versionText })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help', 'help'); Command = 'help'; Data = $helpData; Text = $helpText })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help', '--help'); Command = 'help'; Data = $helpData; Text = $helpText })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help', 'version'); Command = 'help'; Data = $versionHelpData; Text = $versionHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('version', '--help'); Command = 'help'; Data = $versionHelpData; Text = $versionHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help', 'validate'); Command = 'help'; Data = $validateHelpData; Text = $validateHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('validate', '--help'); Command = 'help'; Data = $validateHelpData; Text = $validateHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('help', 'resume'); Command = 'help'; Data = $resumeHelpData; Text = $resumeHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('resume', '--help'); Command = 'help'; Data = $resumeHelpData; Text = $resumeHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('resume', 'check', '--help'); Command = 'help'; Data = $resumeHelpData; Text = $resumeHelp })
    $successes.Add([pscustomobject]@{ A = [string[]]@('--'); Command = 'help'; Data = $rootData; Text = $root })
    $successes.Add([pscustomobject]@{ A = [string[]]@('--', 'version'); Command = 'version'; Data = $versionData; Text = $versionText })

    foreach ($s in $successes) {
        Add-Check -Category 'success' -ArgumentList $s.A -Code 0 -Command $s.Command -DataJson $s.Data -Text $s.Text
        Add-Check -Category 'success' -ArgumentList ([string[]](@('--json') + $s.A)) -Code 0 -Command $s.Command -DataJson $s.Data -Text $s.Text -AsJson
        if ($s.A -notcontains '--') {
            Add-Check -Category 'success' -ArgumentList ([string[]]($s.A + @('--json'))) -Code 0 -Command $s.Command -DataJson $s.Data -Text $s.Text -AsJson
        }
    }

    foreach ($command in @('init', 'status', 'next', 'claim', 'transition', 'verify', 'handoff')) {
        $forms = New-Object 'System.Collections.Generic.List[string[]]'
        $forms.Add([string[]]@($command))
        $forms.Add([string[]]@('help', $command))
        foreach ($a in $forms) {
            Add-Check -Category 'unavailable' -ArgumentList $a -Code 3 -Command $command
            Add-Check -Category 'unavailable' -ArgumentList ([string[]](@('--json') + $a)) -Code 3 -Command $command -AsJson
        }
    }

    $invalid = New-Object 'System.Collections.Generic.List[string[]]'
    $invalid.Add([string[]]@('bogus'))
    $invalid.Add([string[]]@('Version'))
    $invalid.Add([string[]]@(''))
    $invalid.Add([string[]]@('-h'))
    $invalid.Add([string[]]@('-v'))
    $invalid.Add([string[]]@('--json=true'))
    $invalid.Add([string[]]@('--help', '--version'))
    $invalid.Add([string[]]@('version', 'extra'))
    $invalid.Add([string[]]@('version', '--help', '--bad'))
    $invalid.Add([string[]]@('validate', '--protocol-version', 'candidate-protocol-b01'))
    $invalid.Add([string[]]@('validate', '--profile', 'lite'))
    $invalid.Add([string[]]@('help', 'bogus'))
    $invalid.Add([string[]]@('--', '--json'))
    $invalid.Add([string[]]@('--', '--help'))
    $invalid.Add([string[]]@('--', '--version'))
    $invalid.Add([string[]]@('version', '--', '--help'))
    $invalid.Add([string[]]@('--', '--'))
    $invalid.Add([string[]]@('validate'))
    $invalid.Add([string[]]@('validate', 'a.md', 'b.md'))
    $invalid.Add([string[]]@('validate', 'x.json'))
    $invalid.Add([string[]]@('validate', 'x.MD'))
    $invalid.Add([string[]]@('validate', '-x.md'))
    $invalid.Add([string[]]@('validate', '--', '-x.md'))
    $invalid.Add([string[]]@('resume'))
    $invalid.Add([string[]]@('resume', 'X'))
    $invalid.Add([string[]]@('resume', 'x.json'))
    $invalid.Add([string[]]@('resume', 'check'))
    $invalid.Add([string[]]@('resume', 'check', 'x.yaml'))
    $invalid.Add([string[]]@('resume', 'check', 'a.json', 'b.json'))
    $invalid.Add([string[]]@('help', 'resume', 'check'))
    $invalid.Add([string[]]@('check'))
    foreach ($a in $invalid) {
        Add-Check -Category 'invalid' -ArgumentList $a -Code 2
        Add-Check -Category 'invalid' -ArgumentList ([string[]](@('--json') + $a)) -Code 2 -AsJson
    }

    Add-Check -Category 'special' -ArgumentList ([string[]]@('--json', '--json', 'version')) -Code 2 -AsJson
    Add-Check -Category 'special' -ArgumentList ([string[]]@('--bad', '--json')) -Code 2 -AsJson
    Add-Check -Category 'special' -ArgumentList ([string[]]@('version', '--json', '--help')) -Code 0 -Command 'help' -DataJson $versionHelpData -Text $versionHelp -AsJson
}

# smoke.py both(): the text check, then the same arguments behind --json.
function Add-Both {
    param([string]$Category, [string[]]$ArgumentList, [int]$Code, [string]$Command, [string]$DataJson, [string]$Text)
    Add-Check -Category $Category -ArgumentList $ArgumentList -Code $Code -Command $Command -DataJson $DataJson -Text $Text
    Add-Check -Category $Category -ArgumentList ([string[]](@('--json') + $ArgumentList)) -Code $Code -Command $Command -DataJson $DataJson -Text $Text -AsJson
}

# smoke.py validated(). Diagnostics are 'CODE|location' strings, in output order.
function Add-Validated {
    param([string]$Path, [object]$Family, [string]$Result = 'valid', [string[]]$Diagnostics = @())
    $familyJson = if ($null -eq $Family) { 'null' } else { ConvertTo-GoJsonString ([string]$Family) }
    $items = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Text.StringBuilder
    foreach ($d in $Diagnostics) {
        $parts = $d.Split([char]'|')
        $items.Add('{"code":' + (ConvertTo-GoJsonString $parts[0]) + ',"location":' + (ConvertTo-GoJsonString $parts[1]) + '}')
        if ($parts[1].Length -gt 0) { [void]$lines.Append($parts[0] + ' ' + $parts[1] + "`n") } else { [void]$lines.Append($parts[0] + "`n") }
    }
    $data = '{"coverage":"structural-only","family":' + $familyJson + ',"result":' + (ConvertTo-GoJsonString $Result) + ',"diagnostics":[' + [string]::Join(',', $items.ToArray()) + ']}'
    if ($Result -eq 'valid') {
        $text = "aip validate: valid`nfamily: " + [string]$Family + "`ncoverage: structural-only`n"
        $code = 0
    } else {
        $text = "aip validate: rejected`nresult: " + $Result + "`n" + $lines.ToString() + "coverage: structural-only`n"
        $code = 4
    }
    Add-Both -Category 'validate' -ArgumentList ([string[]]@('validate', $Path)) -Code $code -Command 'validate' -DataJson $data -Text $text
    Add-Both -Category 'validate' -ArgumentList ([string[]]@('validate', '--', $Path)) -Code $code -Command 'validate' -DataJson $data -Text $text
}

# smoke.py resumed().
function Add-Resumed {
    param([string]$Path, [string[]]$Codes = @())
    $quoted = @($Codes | ForEach-Object { ConvertTo-GoJsonString $_ })
    $consistent = if ($Codes.Length -eq 0) { 'true' } else { 'false' }
    $data = '{"coverage":"supplied-snapshot-only","consistent":' + $consistent + ',"authorized":false,"codes":[' + [string]::Join(',', [string[]]$quoted) + ']}'
    if ($Codes.Length -gt 0) {
        $text = "aip resume check: inconsistent`n" + [string]::Join('', [string[]]@($Codes | ForEach-Object { $_ + "`n" })) + "coverage: supplied-snapshot-only`nauthorized: false`n"
        $code = 4
    } else {
        $text = "aip resume check: consistent`ncoverage: supplied-snapshot-only`nauthorized: false`n"
        $code = 0
    }
    Add-Both -Category 'resume' -ArgumentList ([string[]]@('resume', 'check', $Path)) -Code $code -Command 'resume check' -DataJson $data -Text $text
    Add-Both -Category 'resume' -ArgumentList ([string[]]@('resume', 'check', '--', $Path)) -Code $code -Command 'resume check' -DataJson $data -Text $text
}

# Case-for-case port of the file part of suite() in smoke.py (72 checks per suite). Paths are
# relative to the suite directory, exactly as smoke.py passes them; no output embeds a path.
function Initialize-FileCases {
    $d = $script:FixtureSubdir + '/'
    Add-Validated ($d + 'config.yaml') 'project-config'
    Add-Validated ($d + 'story.md') 'story'
    Add-Validated ($d + 'spec.yml') 'specification-reference'
    Add-Validated ($d + 'check.yaml') 'required-check'
    Add-Validated ($d + 'schema.yaml') 'project-config' 'schema-invalid' @('SCHEMA-KEYWORD|additionalProperties', 'SCHEMA-KEYWORD|type')
    Add-Validated ($d + 'alias.yaml') $null 'structural-reject' @('D3-ALIAS|stream')
    Add-Validated ($d + 'size.yaml') $null 'structural-reject' @('D3-SIZE|file')
    Add-Validated ($d + 'candidate.yaml') $null 'unsupported-version' @('SCHEMA-VERSION-UNSUPPORTED|/schemaVersion')
    Add-Validated ($d + 'story.yaml') $null 'form-mismatch' @('FORM-FAMILY-MISMATCH|/schemaVersion')
    Add-Validated ($d + 'config.md') $null 'form-mismatch' @('FORM-FAMILY-MISMATCH|/schemaVersion')
    foreach ($missing in @('missing.md', 'folder.md')) {
        Add-Validated ($d + $missing) $null 'input-unreadable'
    }
    Add-Resumed ($d + 'fresh.json')
    Add-Resumed ($d + 'moved.json') @('RES-POLICY-CHANGED', 'RES-STORY-NOT-ACTIVE')
    Add-Resumed ($d + 'noscope.json') @('RES-HANDOFF-SCHEMA-INVALID')
    Add-Resumed ($d + 'dup.json') @('RES-INPUT-INVALID')
    foreach ($missing in @('missing.json', 'folder.json')) {
        Add-Resumed ($d + $missing) @('RES-INPUT-UNREADABLE')
    }
    Initialize-ProjectCases
}

# IC-02 revision 3 project rows. Files are @{ Path; Family; Result; Diagnostics = 'CODE|location' };
# notes are 'severity|CODE|path'. Expected bytes follow internal/cli/project_test.go G1-G4; the
# root is the token, replaced per suite.
function Add-Project {
    param([string]$Cwd, [int]$Code, [string]$Result, [bool]$HasRoot, [object[]]$Files = @(), [string[]]$Notes = @())
    $valid = 0; $rejected = 0; $errors = 0; $notices = 0
    $text = New-Object System.Text.StringBuilder
    if ($Code -eq 0) { [void]$text.Append("aip validate --project: valid`n") }
    else { [void]$text.Append("aip validate --project: rejected`nresult: " + $Result + "`n") }
    if ($HasRoot) { [void]$text.Append('root: ' + $script:RootToken + "`n") }
    $fileJson = New-Object System.Collections.Generic.List[string]
    foreach ($f in $Files) {
        if ($f.Result -eq 'valid') { $valid++ } else { $rejected++ }
        $family = if ($null -eq $f.Family) { '-' } else { [string]$f.Family }
        [void]$text.Append('file ' + $f.Result + ' ' + $family + ' ' + $f.Path + "`n")
        $diags = New-Object System.Collections.Generic.List[string]
        foreach ($d in @($f.Diagnostics)) {
            if ($null -eq $d) { continue }
            $parts = $d.Split([char]'|')
            [void]$text.Append('  ' + $parts[0] + ' ' + $parts[1] + "`n")
            $diags.Add('{"code":' + (ConvertTo-GoJsonString $parts[0]) + ',"location":' + (ConvertTo-GoJsonString $parts[1]) + '}')
        }
        $familyJson = if ($null -eq $f.Family) { 'null' } else { ConvertTo-GoJsonString ([string]$f.Family) }
        $fileJson.Add('{"path":' + (ConvertTo-GoJsonString $f.Path) + ',"family":' + $familyJson + ',"result":' + (ConvertTo-GoJsonString $f.Result) + ',"diagnostics":[' + [string]::Join(',', $diags.ToArray()) + ']}')
    }
    $noteJson = New-Object System.Collections.Generic.List[string]
    foreach ($n in $Notes) {
        $parts = $n.Split([char]'|')
        if ($parts[0] -eq 'error') { $errors++ } else { $notices++ }
        $line = $parts[0] + ' ' + $parts[1]
        if ($parts[2].Length -gt 0) { $line += ' ' + $parts[2] }
        [void]$text.Append($line + "`n")
        $noteJson.Add('{"code":' + (ConvertTo-GoJsonString $parts[1]) + ',"severity":' + (ConvertTo-GoJsonString $parts[0]) + ',"path":' + (ConvertTo-GoJsonString $parts[2]) + '}')
    }
    [void]$text.Append(('summary: valid={0} rejected={1} errors={2} notices={3}' -f $valid, $rejected, $errors, $notices) + "`ncoverage: structural-only`n")
    $rootJson = if ($HasRoot) { $script:Quote + $script:RootToken + $script:Quote } else { 'null' }
    $data = '{"coverage":"structural-only","scope":"project","root":' + $rootJson + ',"shadowedRoots":[],"result":' + (ConvertTo-GoJsonString $Result) +
        (',"summary":{{"valid":{0},"rejected":{1},"errors":{2},"notices":{3}}}' -f $valid, $rejected, $errors, $notices) +
        ',"files":[' + [string]::Join(',', $fileJson.ToArray()) + '],"project":[' + [string]::Join(',', $noteJson.ToArray()) + ']}'
    $argv = [string[]]@('validate', '--project')
    Add-Check -Category 'project' -ArgumentList $argv -Code $Code -Command 'validate' -DataJson $data -Text $text.ToString() -Cwd $Cwd
    Add-Check -Category 'project' -ArgumentList ([string[]](@('--json') + $argv)) -Code $Code -Command 'validate' -DataJson $data -Text $text.ToString() -AsJson -Cwd $Cwd
}

# P01-P05 (revision 3 §8). Each tree has a .git directory at its root, so discovery stops there
# and the shadow search never leaves the tree.
function Initialize-ProjectCases {
    $base = @(
        @{ Path = 'aip.yaml'; Family = 'project-config'; Result = 'valid'; Diagnostics = @() },
        @{ Path = 'checks/acceptance.yaml'; Family = 'required-check'; Result = 'valid'; Diagnostics = @() }
    )
    $story = @{ Path = 'stories/S-001.md'; Family = 'story'; Result = 'valid'; Diagnostics = @() }
    Add-Project -Cwd 'proj-valid' -Code 0 -Result 'valid' -HasRoot $true -Files ($base + $story)
    Add-Project -Cwd 'proj-missing' -Code 4 -Result 'project-config-missing' -HasRoot $false -Notes @('error|PROJECT-CONFIG-MISSING|')
    Add-Project -Cwd 'proj-junction' -Code 0 -Result 'valid' -HasRoot $true -Files ($base + $story) -Notes @('notice|PROJECT-ENTRY-SKIPPED|linkdir')
    $legacy = @{ Path = 'stories/legacy.md'; Family = $null; Result = 'unsupported-version'; Diagnostics = @('SCHEMA-VERSION-UNSUPPORTED|/schemaVersion') }
    Add-Project -Cwd 'proj-legacy' -Code 4 -Result 'rejected' -HasRoot $true -Files ($base + $legacy)
    Add-Project -Cwd 'proj-deep' -Code 4 -Result 'project-limit-exceeded' -HasRoot $true -Notes @('error|PROJECT-LIMIT-DEPTH|')
}

# The path aip prints as root: Go's filepath.EvalSymlinks on Windows gives the upper-case drive
# letter and the on-disk long name and case of every component, even for an 8.3 TEMP path.
function Get-LongPath {
    param([string]$Path)
    $parts = [System.IO.Path]::GetFullPath($Path).TrimEnd($script:Backslash).Split($script:Backslash)
    $current = $parts[0].ToUpperInvariant() + $script:Backslash
    for ($i = 1; $i -lt $parts.Length; $i++) {
        if ($parts[$i].Length -eq 0) { continue }
        $found = @((New-Object System.IO.DirectoryInfo($current)).GetFileSystemInfos($parts[$i]))
        if ($found.Count -gt 1) { $found = @($found | Where-Object { $_.Name -ieq $parts[$i] }) }
        if ($found.Count -ne 1) { throw ('Cannot resolve the long name of ' + $Path) }
        $current = Join-Path $current $found[0].Name
    }
    return $current
}

function Write-TreeFile {
    param([string]$Root, [string]$Relative, [byte[]]$Bytes)
    $path = Join-Path $Root $Relative
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir) }
    [System.IO.File]::WriteAllBytes($path, $Bytes)
}

# Builds the five project trees in the suite directory from the pinned fixtures and returns
# a map from tree name to its canonical root. Junctions made here are listed for cleanup.
function New-ProjectTrees {
    param([string]$SuiteDir)
    $config = [System.IO.File]::ReadAllBytes((Join-Path $script:FixtureSource 'config.yaml'))
    $check = [System.IO.File]::ReadAllBytes((Join-Path $script:FixtureSource 'check.yaml'))
    $story = [System.IO.File]::ReadAllBytes((Join-Path $script:FixtureSource 'story.md'))
    $storyText = $script:Utf8.GetString($story)
    if ($storyText.IndexOf('schemaVersion: aip-story-1', [StringComparison]::Ordinal) -lt 0) { throw 'story.md has no aip-story-1 schemaVersion.' }
    $legacy = Get-Utf8Bytes ($storyText.Replace('schemaVersion: aip-story-1', 'schemaVersion: "0.1.0-b01.s4"'))
    $roots = @{}
    $junctions = New-Object System.Collections.Generic.List[string]
    foreach ($name in $script:ProjectTrees) {
        $root = Join-Path $SuiteDir $name
        [void](New-Item -ItemType Directory -Path (Join-Path $root '.git'))
        if ($name -ne 'proj-missing') { Write-TreeFile $root 'aip.yaml' $config }
        if ($name -in @('proj-valid', 'proj-junction', 'proj-legacy')) { Write-TreeFile $root 'checks\acceptance.yaml' $check }
        if ($name -in @('proj-valid', 'proj-junction')) { Write-TreeFile $root 'stories\S-001.md' $story }
        if ($name -eq 'proj-legacy') { Write-TreeFile $root 'stories\legacy.md' $legacy }
        if ($name -eq 'proj-junction') {
            $target = Join-Path $root 'target'
            [void](New-Item -ItemType Directory -Path $target)
            $link = Join-Path $root 'linkdir'
            [void](New-Item -ItemType Junction -Path $link -Value $target)
            $junctions.Add($link)
        }
        if ($name -eq 'proj-deep') {
            # 33 nested directories: the 33rd is one past the depth bound of 32.
            $deep = $root
            for ($i = 0; $i -lt 33; $i++) { $deep = Join-Path $deep 'd' }
            [void](New-Item -ItemType Directory -Path $deep)
        }
        $roots[$name] = Get-LongPath $root
    }
    return [pscustomobject]@{ Roots = $roots; Junctions = $junctions.ToArray() }
}

# The expected stdout of a case in this suite: the root token replaced, raw or JSON-escaped.
function Get-ExpectedStdout {
    param([object]$Case, [hashtable]$Roots)
    if ([string]::IsNullOrEmpty($Case.Cwd)) { return $Case.Stdout }
    $root = [string]$Roots[$Case.Cwd]
    if ($Case.Json) {
        $escaped = ConvertTo-GoJsonString $root
        $root = $escaped.Substring(1, $escaped.Length - 2)
    }
    return (Get-Utf8Bytes ($script:Utf8.GetString($Case.Stdout).Replace($script:RootToken, $root)))
}

# Checks -FixtureDir against the pinned SHA-256 table; any missing or changed file is a setup error.
function Test-FixtureDir {
    param([string]$Path)
    if (-not [System.IO.Path]::IsPathRooted($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw 'FixtureDir must be an absolute path to an existing directory.'
    }
    $root = [System.IO.Path]::GetFullPath($Path)
    $hashes = [ordered]@{}
    foreach ($name in @($script:FixtureSha256.Keys)) {
        $file = Join-Path $root $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "FixtureDir is missing $name." }
        $actual = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($file))
        if ($actual -cne $script:FixtureSha256[$name]) { throw "FixtureDir file $name does not match its pinned SHA-256." }
        $hashes[$name] = $actual
    }
    return [pscustomobject]@{ Root = $root; Hashes = $hashes }
}

# Stages the pinned inputs into <suite dir>\SECRET-inputs, as smoke.py does, and re-checks each copy.
function Copy-Fixtures {
    param([string]$SuiteDir)
    $target = Join-Path $SuiteDir $script:FixtureSubdir
    [void](New-Item -ItemType Directory -Path $target)
    foreach ($folder in $script:FixtureFolders) { [void](New-Item -ItemType Directory -Path (Join-Path $target $folder)) }
    foreach ($name in @($script:FixtureSha256.Keys)) {
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $script:FixtureSource $name))
        if ((Get-Sha256Hex $bytes) -cne $script:FixtureSha256[$name]) { throw "Fixture $name changed after verification." }
        [System.IO.File]::WriteAllBytes((Join-Path $target $name), $bytes)
    }
}

function Test-ContainsSecret {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return $false }
    # Latin-1 maps each byte to one char, so an ordinal search finds the raw ASCII marker bytes.
    return ($script:Latin1.GetString($Bytes).IndexOf($script:SecretMarker, [StringComparison]::Ordinal) -ge 0)
}

function Find-Case {
    param([string[]]$ArgumentList)
    foreach ($case in $script:Cases) {
        if (Test-StringArrayEqual $case.Arguments $ArgumentList) { return $case }
    }
    return $null
}

# ------------------------------------------------------------------ process execution

# .NET Framework creates the redirected stdin StreamWriter with Console.InputEncoding and enables
# AutoFlush at Process.Start, which writes that encoding's preamble (a UTF-8 BOM on UTF-8 consoles)
# into the child's stdin. Use BOM-less UTF-8 for this process only, fail closed if a preamble
# remains, and restore the original encoding on exit.
function Set-StdinEncoding {
    try {
        $original = [Console]::InputEncoding
        $script:OriginalInputEncoding = $original
        $script:OriginalInputCodePage = $original.CodePage
        $script:OriginalPreambleBytes = $original.GetPreamble().Length
    } catch {
        $script:OriginalInputEncoding = $null
    }
    [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
    $preamble = [Console]::InputEncoding.GetPreamble().Length
    if ($preamble -ne 0) { throw "stdin encoding still has a $preamble-byte preamble; refusing to run." }
}

function Restore-StdinEncoding {
    if ($null -ne $script:OriginalInputEncoding) {
        try { [Console]::InputEncoding = $script:OriginalInputEncoding } catch { }
    }
}

# Starts one child with all three standard streams redirected and captures stdout/stderr bytes.
# Data writes StdinBytes and closes; Eof closes before writing; OpenUnused keeps the pipe open and
# unwritten, either until the child exits (HoldOpenMs 0) or for HoldOpenMs before closing.
function Invoke-ChildProcess {
    param(
        [string]$FileName,
        [string]$Arguments,
        [string]$Mode,
        [string]$WorkingDirectory,
        [byte[]]$StdinBytes,
        [int]$HoldOpenMs = 0,
        [System.Collections.IDictionary]$Environment
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($null -ne $Environment) {
        $psi.EnvironmentVariables.Clear()
        foreach ($key in $Environment.Keys) {
            $psi.EnvironmentVariables[$key] = $Environment[$key]
        }
    }
    if ($null -eq $StdinBytes) { $StdinBytes = $script:Empty }

    $stdout = New-Object System.IO.MemoryStream
    $stderr = New-Object System.IO.MemoryStream
    $stdinNote = $null
    $killNote = $null
    $timedOut = $false
    $copyComplete = $false
    $exitCode = $null
    $earlyExit = $null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $process = [System.Diagnostics.Process]::Start($psi)
    try {
        $outTask = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
        $errTask = $process.StandardError.BaseStream.CopyToAsync($stderr)
        if ($Mode -eq 'Data') {
            # smoke.py equivalent: write raw bytes through the base stream (no encoder), then close.
            # A broken pipe means the child already exited, which subprocess.run also ignores.
            try {
                $process.StandardInput.BaseStream.Write($StdinBytes, 0, $StdinBytes.Length)
                $process.StandardInput.BaseStream.Flush()
            } catch [System.IO.IOException] { $stdinNote = 'stdin-write-after-exit' }
            try { $process.StandardInput.Close() } catch [System.IO.IOException] { $stdinNote = 'stdin-close-after-exit' }
        } elseif ($Mode -eq 'Eof') {
            try { $process.StandardInput.Close() } catch [System.IO.IOException] { $stdinNote = 'stdin-close-after-exit' }
        } elseif ($Mode -eq 'OpenUnused' -and $HoldOpenMs -gt 0) {
            $earlyExit = $process.WaitForExit($HoldOpenMs)
            try { $process.StandardInput.Close() } catch [System.IO.IOException] { $stdinNote = 'stdin-close-after-exit' }
        }
        if ($process.WaitForExit($TimeoutMs)) {
            $exitCode = $process.ExitCode
        } else {
            $timedOut = $true
            try { $process.Kill() } catch { $killNote = $_.Exception.Message }
            [void]$process.WaitForExit($TimeoutMs)
        }
        if ($Mode -eq 'OpenUnused' -and $HoldOpenMs -le 0) {
            try { $process.StandardInput.Close() } catch [System.IO.IOException] { $stdinNote = 'stdin-close-after-exit' }
        }
        try {
            $copyComplete = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outTask, $errTask), $TimeoutMs)
        } catch {
            $copyComplete = $false
        }
    } finally {
        $watch.Stop()
        $process.Dispose()
    }
    return [pscustomobject]@{
        Exit         = $exitCode
        Stdout       = $stdout.ToArray()
        Stderr       = $stderr.ToArray()
        TimedOut     = $timedOut
        CopyComplete = $copyComplete
        DurationMs   = [int]$watch.ElapsedMilliseconds
        StdinNote    = $stdinNote
        KillNote     = $killNote
        EarlyExit    = $earlyExit
    }
}

function Invoke-AipProcess {
    param([string[]]$ArgumentList, [string]$Mode, [string]$WorkingDirectory)
    return Invoke-ChildProcess -FileName $script:ExePath -Arguments (Join-CommandLine $ArgumentList) -Mode $Mode `
        -WorkingDirectory $WorkingDirectory -StdinBytes $script:StdinData -Environment $script:ChildEnvironment
}

# Verifies the exact bytes a child receives on stdin in each mode, using a built-in powershell.exe
# probe that copies raw stdin to hex on stdout. aip.exe never reads stdin, so this is the only way
# to show that Data delivers bytes unchanged and that Eof/OpenUnused deliver nothing (no BOM).
function Test-StdinDelivery {
    $probeScript = '$in = [Console]::OpenStandardInput(); $buffer = New-Object System.IO.MemoryStream; $in.CopyTo($buffer); [Console]::Out.Write([BitConverter]::ToString($buffer.ToArray()))'
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($probeScript))
    $probe = Join-Path $PSHOME 'powershell.exe'
    $arguments = '-NoProfile -NonInteractive -EncodedCommand ' + $encoded
    $binary = [byte[]](0x00, 0xFF, 0xEF, 0xBB, 0xBF, 0x0D, 0x0A, 0x80, 0x7F, 0x1A)
    $cases = @(
        [pscustomobject]@{ Name = 'data-smoke-bytes'; Mode = 'Data'; Bytes = $script:StdinData; Hold = 0; Expected = [BitConverter]::ToString($script:StdinData) },
        [pscustomobject]@{ Name = 'data-binary-bytes'; Mode = 'Data'; Bytes = $binary; Hold = 0; Expected = [BitConverter]::ToString($binary) },
        [pscustomobject]@{ Name = 'eof-empty'; Mode = 'Eof'; Bytes = $script:Empty; Hold = 0; Expected = '' },
        [pscustomobject]@{ Name = 'open-unused-empty'; Mode = 'OpenUnused'; Bytes = $script:Empty; Hold = 1000; Expected = '' }
    )
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($case in $cases) {
        $res =Invoke-ChildProcess -FileName $probe -Arguments $arguments -Mode $case.Mode -WorkingDirectory ([System.IO.Path]::GetTempPath()) `
            -StdinBytes $case.Bytes -HoldOpenMs $case.Hold -Environment $null
        $received = $script:Utf8.GetString($res.Stdout).Trim()
        $ok = (-not $res.TimedOut) -and $res.Exit -eq 0 -and ($received -ceq $case.Expected)
        if ($case.Mode -eq 'OpenUnused') { $ok = $ok -and ($res.EarlyExit -eq $false) }
        $results.Add([ordered]@{
                name          = $case.Name
                mode          = $case.Mode
                expectedHex   = $case.Expected
                receivedHex   = $received
                probeExit     = $res.Exit
                timedOut      = $res.TimedOut
                earlyExit     = $res.EarlyExit
                stderrBytes   = $res.Stderr.Length
                passed        = $ok
            })
    }
    return , $results.ToArray()
}

function Write-Record {
    param([System.Collections.IDictionary]$Record)
    $script:Log.WriteLine((ConvertTo-Json -InputObject $Record -Compress -Depth 5))
}

function Invoke-Check {
    param([object]$Case, [string]$Mode, [string]$State, [string]$WorkingDirectory, [hashtable]$Roots = @{})
    $failed = 0
    $hangs = 0
    $expectedStdout = Get-ExpectedStdout $Case $Roots
    $cwd = if ([string]::IsNullOrEmpty($Case.Cwd)) { $WorkingDirectory } else { Join-Path $WorkingDirectory $Case.Cwd }
    for ($r = 1; $r -le $Repeat; $r++) {
        $res = Invoke-AipProcess -ArgumentList $Case.Arguments -Mode $Mode -WorkingDirectory $cwd
        $reasons = New-Object System.Collections.Generic.List[string]
        if ($res.TimedOut) {
            $reasons.Add('timeout')
            $hangs++
        } elseif (-not $res.CopyComplete) {
            $reasons.Add('output-incomplete')
        } else {
            if ($res.Exit -ne $Case.Exit) { $reasons.Add(('exit {0} expected {1}' -f $res.Exit, $Case.Exit)) }
            if (-not (Test-BytesEqual $res.Stdout $expectedStdout)) { $reasons.Add('stdout-mismatch') }
            if (-not (Test-BytesEqual $res.Stderr $Case.Stderr)) { $reasons.Add('stderr-mismatch') }
            # smoke.py: the SECRET-inputs path marker must never be echoed on either stream.
            if ((Test-ContainsSecret $res.Stdout) -or (Test-ContainsSecret $res.Stderr)) { $reasons.Add('path-echoed') }
        }
        $passed = ($reasons.Count -eq 0)
        if (-not $passed) { $failed++ }
        $record = [ordered]@{
            caseId       = $Case.Id
            category     = $Case.Category
            args         = $Case.Arguments
            stdinMode    = $Mode
            dirState     = $State
            repetition   = $r
            exit         = $res.Exit
            expectedExit = $Case.Exit
            stdoutBytes  = $res.Stdout.Length
            stdoutSha256 = (Get-Sha256Hex $res.Stdout)
            stderrBytes  = $res.Stderr.Length
            stderrSha256 = (Get-Sha256Hex $res.Stderr)
            durationMs   = $res.DurationMs
            stdinNote    = $res.StdinNote
            killNote     = $res.KillNote
            passed       = $passed
            reasons      = $reasons.ToArray()
        }
        if (-not $passed) {
            $record['stdoutHexPrefix'] = Get-HexPrefix $res.Stdout
            $record['stderrHexPrefix'] = Get-HexPrefix $res.Stderr
        }
        Write-Record $record
    }
    return [pscustomobject]@{ Executions = $Repeat; Failed = $failed; Hangs = $hangs }
}

function Get-TreeDigest {
    param([string]$Root)
    $entries = New-Object System.Collections.Generic.List[string]
    foreach ($file in @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force)) {
        $relative = $file.FullName.Substring($Root.Length).TrimStart($script:Backslash)
        $entries.Add($relative + '=' + (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($file.FullName))))
    }
    $array = $entries.ToArray()
    [Array]::Sort($array, [StringComparer]::Ordinal)
    return [string]::Join("`n", $array)
}

function Invoke-Suite {
    param([string]$Mode, [string]$State)
    $dir = Join-Path $script:WorkRoot ('aip-contract-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dir)
    $trees = [pscustomobject]@{ Roots = @{}; Junctions = @() }
    if ($script:FileCasesEnabled) {
        Copy-Fixtures -SuiteDir $dir
        $trees = New-ProjectTrees -SuiteDir $dir
    }
    if ($State -eq 'malformed-config') {
        $aiDir = Join-Path $dir '.ai'
        [void](New-Item -ItemType Directory -Path $aiDir)
        [System.IO.File]::WriteAllBytes((Join-Path $aiDir 'config.yaml'), (Get-Utf8Bytes "!!unsafe [ malformed`n"))
    }
    $executions = 0
    $failed = 0
    $hangs = 0
    $treeUnchanged = $false
    $cleanupError = $null
    try {
        $before = Get-TreeDigest $dir
        foreach ($case in $script:Cases) {
            $r = Invoke-Check -Case $case -Mode $Mode -State $State -WorkingDirectory $dir -Roots $trees.Roots
            $executions += $r.Executions
            $failed += $r.Failed
            $hangs += $r.Hangs
        }
        $after = Get-TreeDigest $dir
        $treeUnchanged = ($before -ceq $after)
        Write-Record ([ordered]@{ check = 'fixture-unchanged'; stdinMode = $Mode; dirState = $State; passed = $treeUnchanged })
    } finally {
        # Remove each junction itself first, so recursive deletion never walks through one.
        try {
            foreach ($link in $trees.Junctions) { [System.IO.Directory]::Delete($link, $false) }
            Remove-Item -LiteralPath $dir -Recurse -Force
        } catch { $cleanupError = $_.Exception.Message }
    }
    return [pscustomobject]@{
        Mode          = $Mode
        State         = $State
        Checks        = $script:Cases.Count
        Executions    = $executions
        Failed        = $failed
        Hangs         = $hangs
        TreeUnchanged = $treeUnchanged
        CleanupError  = $cleanupError
    }
}

# ------------------------------------------------------------------ outputs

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

function Get-CategoryCounts {
    $counts = [ordered]@{}
    foreach ($case in $script:Cases) {
        if ($counts.Contains($case.Category)) { $counts[$case.Category]++ } else { $counts[$case.Category] = 1 }
    }
    return $counts
}

function Get-FileCaseState {
    if ($script:FileCasesEnabled) { return 'run' }
    return 'skipped'
}

function Write-Manifest {
    param([string]$Path)
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($case in $script:Cases) {
        $items.Add([ordered]@{
                id        = $case.Id
                category  = $case.Category
                args      = $case.Arguments
                exit      = $case.Exit
                stdoutHex = (ConvertTo-Hex $case.Stdout)
                stderrHex = (ConvertTo-Hex $case.Stderr)
            })
    }
    Write-JsonFile $Path ([ordered]@{
            format         = 'aip-b02-contract-cases-1'
            reference      = 'scripts/cli-foundation/smoke.py suite()'
            casesPerSuite  = $script:Cases.Count
            fileCases      = (Get-FileCaseState)
            categoryCounts = (Get-CategoryCounts)
            cases          = $items.ToArray()
        })
}

# ------------------------------------------------------------------ self-test

function Assert-SelfTest {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) {
        Write-Host ('PASS ' + $Name)
    } else {
        $script:SelfTestFailures++
        if ($Detail) { Write-Host ('FAIL ' + $Name + ': ' + $Detail) } else { Write-Host ('FAIL ' + $Name) }
    }
}

function Invoke-SelfTest {
    $quoteVectors = New-Object 'System.Collections.Generic.List[string[]]'
    $quoteVectors.Add([string[]]@('', '""'))
    $quoteVectors.Add([string[]]@('version', 'version'))
    $quoteVectors.Add([string[]]@('--json=true', '--json=true'))
    $quoteVectors.Add([string[]]@('a b', '"a b"'))
    $quoteVectors.Add([string[]]@('a"b', '"a\"b"'))
    $quoteVectors.Add([string[]]@('a\b', 'a\b'))
    $quoteVectors.Add([string[]]@('a b\', '"a b\\"'))
    $quoteVectors.Add([string[]]@('a\"b', '"a\\\"b"'))
    $quoteVectors.Add([string[]]@("a`nb", ('"' + "a`nb" + '"')))
    foreach ($v in $quoteVectors) {
        $actual = ConvertTo-CommandLineArgument $v[0]
        Assert-SelfTest ('quote ' + (ConvertTo-GoJsonString $v[0])) ($actual -ceq $v[1]) ('got ' + $actual)
    }

    $roundTrip = @('', ' ', '"', '\', 'a\\b', 'x\\"y', '\\server\share\', "tab`there", ('secret"' + "`n" + '<token>'), 'end\\', 'mixed "quote" and \ slash\')
    foreach ($value in $roundTrip) {
        $parsed = ConvertFrom-CommandLineGo (Join-CommandLine ([string[]]@($value)))
        Assert-SelfTest ('round-trip ' + (ConvertTo-GoJsonString $value)) (Test-StringArrayEqual $parsed ([string[]]@($value)))
    }
    $mismatches = 0
    foreach ($case in $script:Cases) {
        $parsed = ConvertFrom-CommandLineGo (Join-CommandLine $case.Arguments)
        if (-not (Test-StringArrayEqual $parsed $case.Arguments)) { $mismatches++ }
    }
    Assert-SelfTest 'round-trip all case argument vectors' ($mismatches -eq 0) ("$mismatches mismatches")

    $escapeVectors = New-Object 'System.Collections.Generic.List[string[]]'
    $escapeVectors.Add([string[]]@('plain', '"plain"'))
    $escapeVectors.Add([string[]]@('a"b\c', '"a\"b\\c"'))
    $escapeVectors.Add([string[]]@("x`ny`tz`r", '"x\ny\tz\r"'))
    $escapeVectors.Add([string[]]@('<&>', '"\u003c\u0026\u003e"'))
    $escapeVectors.Add([string[]]@([string][char]1, '"\u0001"'))
    $escapeVectors.Add([string[]]@([string][char]8, '"\b"'))
    $escapeVectors.Add([string[]]@([string][char]12, '"\f"'))
    $escapeVectors.Add([string[]]@([string][char]0x2028, '"\u2028"'))
    foreach ($v in $escapeVectors) {
        $actual = ConvertTo-GoJsonString $v[0]
        Assert-SelfTest ('escape ' + $v[1]) ($actual -ceq $v[1]) ('got ' + $actual)
    }

    # Literal expectations copied from internal/cli/run_test.go TestContract (ic02-cli-2).
    $versionJson = Find-Case ([string[]]@('--json', 'version'))
    Assert-SelfTest 'envelope --json version' ((Test-BytesEqual $versionJson.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"version","ok":true,"data":{"name":"aip","version":"dev-scaffold","coverage":"scaffold-only"},"error":null}' + "`n"))) -and $versionJson.Exit -eq 0)
    $bogusJson = Find-Case ([string[]]@('--json', 'bogus'))
    Assert-SelfTest 'envelope --json bogus' ((Test-BytesEqual $bogusJson.Stderr (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":null,"ok":false,"data":null,"error":{"code":"invalid_invocation","message":"Invalid invocation.","hint":"Run aip help."}}' + "`n"))) -and $bogusJson.Exit -eq 2)
    $validate = Find-Case ([string[]]@('validate'))
    Assert-SelfTest 'text validate without a path is invalid' ((Test-BytesEqual $validate.Stderr (Get-Utf8Bytes "aip: invalid_invocation: Invalid invocation.`nRun aip help.`n")) -and $validate.Exit -eq 2)
    $init = Find-Case ([string[]]@('init'))
    Assert-SelfTest 'text init unavailable' ((Test-BytesEqual $init.Stderr (Get-Utf8Bytes "aip: command_unavailable: Command is unavailable in this scaffold.`nImplemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change.`n")) -and $init.Exit -eq 3)
    $help = Find-Case ([string[]]@('help'))
    Assert-SelfTest 'text help root' ((Test-BytesEqual $help.Stdout (Get-Utf8Bytes "AIP CLI`nUsage: aip [--json] <command>`nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change`nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/<changeId>/); no Core lifecycle or closure; a local gate pass is never authority.`n")) -and $help.Stderr.Length -eq 0)
    $helpJson = Find-Case ([string[]]@('--json', 'help', 'resume'))
    Assert-SelfTest 'envelope --json help resume' ((Test-BytesEqual $helpJson.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"help","ok":true,"data":{"topic":"resume","text":"Usage: aip [--json] resume check [--] \u003csnapshot.json\u003e\nCheck one supplied resume snapshot for consistency; never authorizes a resume.\n"},"error":null}' + "`n"))) -and $helpJson.Exit -eq 0)
    $version = Find-Case ([string[]]@('version'))
    Assert-SelfTest 'text version' (Test-BytesEqual $version.Stdout (Get-Utf8Bytes "aip dev-scaffold`n"))
    $empty = Find-Case ([string[]]@(''))
    Assert-SelfTest 'empty argument is a distinct invalid case' ($null -ne $empty -and $empty.Exit -eq 2)

    $sample = Get-Utf8Bytes "abc`n"
    $changed = Get-Utf8Bytes "abd`n"
    $noNewline = Get-Utf8Bytes 'abc'
    Assert-SelfTest 'compare equal bytes' (Test-BytesEqual $sample (Get-Utf8Bytes "abc`n"))
    Assert-SelfTest 'compare detects one-byte change' (-not (Test-BytesEqual $sample $changed))
    Assert-SelfTest 'compare detects missing final LF' (-not (Test-BytesEqual $sample $noNewline))
    Assert-SelfTest 'compare detects stdout/stderr swap' (-not (Test-BytesEqual $bogusJson.Stdout $bogusJson.Stderr))

    Assert-SelfTest 'stdin encoding has no preamble' ([Console]::InputEncoding.GetPreamble().Length -eq 0)
    foreach ($delivery in (Test-StdinDelivery)) {
        Assert-SelfTest ('stdin delivery ' + $delivery.name) ([bool]$delivery.passed) ('expected [' + $delivery.expectedHex + '] received [' + $delivery.receivedHex + '] exit ' + $delivery.probeExit)
    }

    # File cases: literal expectations in the form of internal/cli/golden_test.go (ic02-cli-2).
    $validText = Find-Case ([string[]]@('validate', 'SECRET-inputs/config.yaml'))
    Assert-SelfTest 'text validate valid' ((Test-BytesEqual $validText.Stdout (Get-Utf8Bytes "aip validate: valid`nfamily: project-config`ncoverage: structural-only`n")) -and $validText.Stderr.Length -eq 0 -and $validText.Exit -eq 0)
    $schemaJson = Find-Case ([string[]]@('--json', 'validate', '--', 'SECRET-inputs/schema.yaml'))
    Assert-SelfTest 'envelope --json validate schema-invalid' ((Test-BytesEqual $schemaJson.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"validate","ok":false,"data":{"coverage":"structural-only","family":"project-config","result":"schema-invalid","diagnostics":[{"code":"SCHEMA-KEYWORD","location":"additionalProperties"},{"code":"SCHEMA-KEYWORD","location":"type"}]},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}' + "`n"))) -and $schemaJson.Stderr.Length -eq 0 -and $schemaJson.Exit -eq 4)
    $aliasText = Find-Case ([string[]]@('validate', 'SECRET-inputs/alias.yaml'))
    Assert-SelfTest 'text validate structural-reject' ((Test-BytesEqual $aliasText.Stdout (Get-Utf8Bytes "aip validate: rejected`nresult: structural-reject`nD3-ALIAS stream`ncoverage: structural-only`n")) -and $aliasText.Exit -eq 4)
    $unreadableJson = Find-Case ([string[]]@('--json', 'validate', 'SECRET-inputs/missing.md'))
    Assert-SelfTest 'envelope --json validate input-unreadable' ((Test-BytesEqual $unreadableJson.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"validate","ok":false,"data":{"coverage":"structural-only","family":null,"result":"input-unreadable","diagnostics":[]},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}' + "`n"))) -and $unreadableJson.Exit -eq 4)
    $freshJson = Find-Case ([string[]]@('--json', 'resume', 'check', 'SECRET-inputs/fresh.json'))
    Assert-SelfTest 'envelope --json resume check consistent' ((Test-BytesEqual $freshJson.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"resume check","ok":true,"data":{"coverage":"supplied-snapshot-only","consistent":true,"authorized":false,"codes":[]},"error":null}' + "`n"))) -and $freshJson.Exit -eq 0)
    $movedText = Find-Case ([string[]]@('resume', 'check', '--', 'SECRET-inputs/moved.json'))
    Assert-SelfTest 'text resume check inconsistent' ((Test-BytesEqual $movedText.Stdout (Get-Utf8Bytes "aip resume check: inconsistent`nRES-POLICY-CHANGED`nRES-STORY-NOT-ACTIVE`ncoverage: supplied-snapshot-only`nauthorized: false`n")) -and $movedText.Stderr.Length -eq 0 -and $movedText.Exit -eq 4)
    $echoes = 0
    foreach ($case in $script:Cases) {
        if ((Test-ContainsSecret $case.Stdout) -or (Test-ContainsSecret $case.Stderr)) { $echoes++ }
    }
    Assert-SelfTest 'no expected output contains the path marker' ($echoes -eq 0) ("$echoes cases")
    Assert-SelfTest 'path marker detection' ((Test-ContainsSecret (Get-Utf8Bytes 'x SECRET-inputs/a')) -and -not (Test-ContainsSecret (Get-Utf8Bytes 'secret')))
    Assert-SelfTest 'pinned fixture table has 14 files' ($script:FixtureSha256.Count -eq 14)
    if ([string]::IsNullOrEmpty($FixtureDir)) {
        Write-Host 'SKIP fixture hash check: -FixtureDir not given.'
    } else {
        $fixtureOk = $true
        $fixtureDetail = ''
        try { [void](Test-FixtureDir $FixtureDir) } catch { $fixtureOk = $false; $fixtureDetail = $_.Exception.Message }
        Assert-SelfTest 'FixtureDir matches the pinned SHA-256 table' $fixtureOk $fixtureDetail
    }

    $counts = Get-CategoryCounts
    # Project rows (IC-02 revision 3): literal expectations from internal/cli/project_test.go.
    $p01 = Find-Case ([string[]]@('validate', '--project'))
    Assert-SelfTest 'text validate --project P01 template' ($p01.Cwd -eq 'proj-valid' -and (Test-BytesEqual $p01.Stdout (Get-Utf8Bytes "aip validate --project: valid`nroot: <ROOT>`nfile valid project-config aip.yaml`nfile valid required-check checks/acceptance.yaml`nfile valid story stories/S-001.md`nsummary: valid=3 rejected=0 errors=0 notices=0`ncoverage: structural-only`n")) -and $p01.Exit -eq 0)
    $p02 = @($script:Cases | Where-Object { $_.Cwd -eq 'proj-missing' -and $_.Json })[0]
    Assert-SelfTest 'envelope --json validate --project P02' ((Test-BytesEqual $p02.Stdout (Get-Utf8Bytes ('{"cliContract":"ic02-cli-4","command":"validate","ok":false,"data":{"coverage":"structural-only","scope":"project","root":null,"shadowedRoots":[],"result":"project-config-missing","summary":{"valid":0,"rejected":0,"errors":1,"notices":0},"files":[],"project":[{"code":"PROJECT-CONFIG-MISSING","severity":"error","path":""}]},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}' + "`n"))) -and $p02.Exit -eq 4)
    $p05 = @($script:Cases | Where-Object { $_.Cwd -eq 'proj-deep' -and -not $_.Json })[0]
    Assert-SelfTest 'text validate --project P05' ((Test-BytesEqual $p05.Stdout (Get-Utf8Bytes "aip validate --project: rejected`nresult: project-limit-exceeded`nroot: <ROOT>`nerror PROJECT-LIMIT-DEPTH`nsummary: valid=0 rejected=0 errors=1 notices=0`ncoverage: structural-only`n")) -and $p05.Exit -eq 4)
    $p01Json = @($script:Cases | Where-Object { $_.Cwd -eq 'proj-valid' -and $_.Json })[0]
    $sampleRoot = 'C:\a & b\x'
    $expandedText = $script:Utf8.GetString((Get-ExpectedStdout $p01 @{ 'proj-valid' = $sampleRoot }))
    $expandedJson = $script:Utf8.GetString((Get-ExpectedStdout $p01Json @{ 'proj-valid' = $sampleRoot }))
    Assert-SelfTest 'root token raw in text' ($expandedText.Contains("`nroot: C:\a & b\x`n"))
    Assert-SelfTest 'root token JSON-escaped in JSON' ($expandedJson.Contains('"root":"C:\\a \u0026 b\\x"'))
    $tempLong = Get-LongPath ([System.IO.Path]::GetTempPath())
    Assert-SelfTest 'long path of TEMP has an upper-case drive' ($tempLong.Substring(0, 2) -ceq $tempLong.Substring(0, 2).ToUpperInvariant())
    $shortTemp = $null
    try { $shortTemp = (New-Object -ComObject Scripting.FileSystemObject).GetFolder([System.IO.Path]::GetTempPath()).ShortPath } catch { $shortTemp = $null }
    if ($null -ne $shortTemp -and $shortTemp -cne $tempLong) {
        Assert-SelfTest 'long path expands an 8.3 path' ((Get-LongPath $shortTemp) -ceq $tempLong) ($shortTemp + ' -> ' + (Get-LongPath $shortTemp))
    } else {
        Write-Host 'SKIP 8.3 expansion: TEMP has no distinct short path on this host.'
    }

    Assert-SelfTest 'case count total 221' ($script:Cases.Count -eq 221) ([string]$script:Cases.Count)
    Assert-SelfTest 'case count success 46' ($counts['success'] -eq 46)
    Assert-SelfTest 'case count unavailable 28' ($counts['unavailable'] -eq 28)
    Assert-SelfTest 'case count invalid 62' ($counts['invalid'] -eq 62)
    Assert-SelfTest 'case count special 3' ($counts['special'] -eq 3)
    Assert-SelfTest 'case count validate 48' ($counts['validate'] -eq 48)
    Assert-SelfTest 'case count resume 24' ($counts['resume'] -eq 24)
    Assert-SelfTest 'case count project 10' ($counts['project'] -eq $script:ProjectCasesPerSuite)
    Assert-SelfTest 'file case count 82' (($counts['validate'] + $counts['resume'] + $counts['project']) -eq $script:FileCasesPerSuite)

    if ($script:SelfTestFailures -eq 0) {
        Write-Host 'Self-test passed. This checks the harness only, not aip.exe.'
        return 0
    }
    Write-Host ("Self-test failed: $($script:SelfTestFailures) assertion(s).")
    return 1
}

# ------------------------------------------------------------------ main

function Invoke-Main {
    if ([string]::IsNullOrEmpty($OutDir) -or -not [System.IO.Path]::IsPathRooted($OutDir)) { throw 'OutDir must be an absolute path.' }
    if (Test-Path -LiteralPath $OutDir) { throw 'OutDir must not exist; use a fresh evidence path.' }
    $fixtureHashes = $null
    if ($script:FileCasesEnabled) {
        $fixtures = Test-FixtureDir $FixtureDir
        $script:FixtureSource = $fixtures.Root
        $fixtureHashes = $fixtures.Hashes
    }
    [void](New-Item -ItemType Directory -Path $OutDir)

    if ($EmitManifest) {
        Write-Manifest (Join-Path $OutDir 'cases.json')
        if ([string]::IsNullOrEmpty($Exe)) {
            Write-Host 'Manifest written; no executable run.'
            return 0
        }
    }

    if ([string]::IsNullOrEmpty($Exe) -or -not [System.IO.Path]::IsPathRooted($Exe) -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
        throw 'Exe must be an absolute path to an existing file.'
    }
    $script:ExePath = [System.IO.Path]::GetFullPath($Exe)
    $script:WorkRoot = [System.IO.Path]::GetTempPath()
    $modes = if ($StdinMode -eq 'All') { @('Data', 'Eof', 'OpenUnused') } else { @($StdinMode) }
    $states = @('empty', 'malformed-config')
    $utcStart = [DateTime]::UtcNow

    $preamble = [Console]::InputEncoding.GetPreamble().Length
    $delivery = Test-StdinDelivery
    $deliveryFailures = @($delivery | Where-Object { -not $_.passed }).Count
    $currentVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Write-JsonFile (Join-Path $OutDir 'environment.json') ([ordered]@{
            format                = 'aip-b02-harness-environment-1'
            utcStart              = $utcStart.ToString('o')
            harness               = $script:HarnessPath
            harnessSha256         = (Get-FileHash -LiteralPath $script:HarnessPath -Algorithm SHA256).Hash.ToLowerInvariant()
            exe                   = $script:ExePath
            exeSha256             = (Get-FileHash -LiteralPath $script:ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
            psVersion             = $PSVersionTable.PSVersion.ToString()
            clrVersion            = [string]$PSVersionTable.CLRVersion
            os                    = [ordered]@{
                productName    = (Get-PropertyValue $currentVersion 'ProductName')
                editionId      = (Get-PropertyValue $currentVersion 'EditionID')
                displayVersion = (Get-PropertyValue $currentVersion 'DisplayVersion')
                currentBuild   = (Get-PropertyValue $currentVersion 'CurrentBuild')
                ubr            = (Get-PropertyValue $currentVersion 'UBR')
            }
            processorArchitecture = $env:PROCESSOR_ARCHITECTURE
            workRoot              = $script:WorkRoot
            childEnvironmentNames = @($script:ChildEnvironment.Keys)
            stdinPreambleBytes    = $preamble
            originalInputCodePage = $script:OriginalInputCodePage
            originalPreambleBytes = $script:OriginalPreambleBytes
            stdinDelivery         = $delivery
            timeoutMs            = $TimeoutMs
            repeat                = $Repeat
            modes                 = $modes
            states                = $states
            casesPerSuite         = $script:Cases.Count
            fileCases             = (Get-FileCaseState)
            fixtureDir            = $script:FixtureSource
            fixtureSha256         = $fixtureHashes
            scope                 = 'T05/T06 verification support only; smoke.py remains the reference harness.'
        })
    if ($deliveryFailures -gt 0) { throw "stdin delivery check failed ($deliveryFailures case(s)); see environment.json. No contract cases were run." }

    if (-not $script:FileCasesEnabled) {
        Write-Host ("File cases SKIPPED: -FixtureDir not given; the {0} validate/resume check/validate --project cases (exits 0 and 4) will not run and are not reported as passed." -f $script:FileCasesPerSuite)
    }
    $script:Log = New-Object System.IO.StreamWriter -ArgumentList @((Join-Path $OutDir 'results.jsonl'), $false, $script:Utf8)
    $suites = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($mode in $modes) {
            foreach ($state in $states) {
                Write-Host ("Running stdin mode {0}, directory state {1}" -f $mode, $state)
                $suites.Add((Invoke-Suite -Mode $mode -State $state))
            }
        }
    } finally {
        $script:Log.Dispose()
    }

    $executions = 0
    $failedExecutions = 0
    $hangs = 0
    $treeChanges = 0
    $cleanupErrors = 0
    foreach ($s in $suites) {
        $executions += $s.Executions
        $failedExecutions += $s.Failed
        $hangs += $s.Hangs
        if (-not $s.TreeUnchanged) { $treeChanges++ }
        if ($null -ne $s.CleanupError) { $cleanupErrors++ }
    }
    $result = if ($failedExecutions -eq 0 -and $treeChanges -eq 0) { 'passed' } else { 'failed' }
    Write-JsonFile (Join-Path $OutDir 'summary.json') ([ordered]@{
            format           = 'aip-b02-harness-summary-1'
            utcStart         = $utcStart.ToString('o')
            utcEnd           = [DateTime]::UtcNow.ToString('o')
            casesPerSuite    = $script:Cases.Count
            fileCases        = (Get-FileCaseState)
            fileCasesSkippedPerSuite = $(if ($script:FileCasesEnabled) { 0 } else { $script:FileCasesPerSuite })
            categoryCounts   = (Get-CategoryCounts)
            repeat           = $Repeat
            modes            = $modes
            states           = $states
            executions       = $executions
            failedExecutions = $failedExecutions
            hangs            = $hangs
            treeChanges      = $treeChanges
            cleanupErrors    = $cleanupErrors
            suites           = $suites.ToArray()
            result           = $result
            notCovered       = @('child started with no stdin handle (requires native CreateProcess)')
            note             = 'Harness result only. Not T05 evidence; T06 also requires the clean runtime-only guest preflight recorded by Invoke-T05Run.ps1.'
        })
    Write-Host ("Harness {0}: {1} executions, {2} failed, {3} hangs, {4} fixture changes." -f $result, $executions, $failedExecutions, $hangs, $treeChanges)
    if ($script:FileCasesEnabled) {
        Write-Host ("Scope: {0} checks per suite, grammar and file cases (validate, resume check, validate --project)." -f $script:Cases.Count)
    } else {
        Write-Host ("Scope: {0} grammar checks per suite only; the {1} file cases were SKIPPED (no -FixtureDir), not passed." -f $script:Cases.Count, $script:FileCasesPerSuite)
    }
    if ($result -eq 'passed') { return 0 }
    return 1
}

$exitCode = 2
try {
    Initialize-Cases
    # Self-test always builds the file cases (their expected bytes need no fixture files).
    $script:FileCasesEnabled = -not [string]::IsNullOrEmpty($FixtureDir)
    if ($SelfTest -or $script:FileCasesEnabled) { Initialize-FileCases }
    Set-StdinEncoding
    if ($SelfTest) {
        $exitCode = Invoke-SelfTest
    } else {
        $exitCode = Invoke-Main
    }
} catch {
    [Console]::Error.WriteLine('aip-contract: setup error: ' + $_.Exception.Message)
    $exitCode = 2
} finally {
    Restore-StdinEncoding
}
exit $exitCode
