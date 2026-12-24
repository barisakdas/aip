#Requires -Version 5.1
<#
.SYNOPSIS
    Host-only: build the read-only B02-S1 T05/T06 transfer ISO from a prepared staging directory.

.DESCRIPTION
    Checks the staging layout and the aip.exe hash, copies the hash-pinned harness input files from
    -FixtureSourceDir into staging fixtures\ (each source file and each copy must match the pinned
    SHA-256), writes SHA256SUMS (relative paths, LF) into the staging directory, then builds an
    ISO 9660 + Joliet + UDF image with the built-in Windows IMAPI2 file system COM object. Writing
    the COM image stream to disk uses a small Add-Type helper that the .NET Framework compiles on
    the host; nothing is compiled or run in the guest.

    No downloads, no administrator rights, no system changes. The guest verifies every file against
    SHA256SUMS before use (Invoke-T05Run.ps1).

    Required staging layout:
        aip.exe
        scripts\Invoke-AipContract.ps1
        scripts\Invoke-KnownEventControls.ps1
        scripts\Invoke-T05Run.ps1
        scripts\Test-TraceResult.ps1
        scripts\allowlist.json
        tools\Procmon64.exe
    The script adds fixtures\<14 files> itself; StagingDir must not already contain fixtures\.
    -FixtureSourceDir defaults to the fixtures directory beside this script (vm\fixtures).

    Exit codes: 0 ISO written; 2 setup or input error.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File New-TransferIso.ps1 -StagingDir C:\aip-stage -IsoPath C:\aip-iso\aip-t05.iso -ExpectedExeSha256 <64 lowercase hex>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$StagingDir,
    [Parameter(Mandatory = $true)]
    [string]$IsoPath,
    [string]$FixtureSourceDir = (Join-Path $PSScriptRoot 'fixtures'),
    [ValidatePattern('^[A-Z0-9_]{1,16}$')]
    [string]$VolumeName = 'AIP_T05',
    # Required, no default: SHA-256 of the aip.exe build under test, 64 lowercase hex characters.
    [Parameter(Mandatory = $true)]
    [ValidatePattern('(?-i)^[0-9a-f]{64}\z')]
    [string]$ExpectedExeSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Ascii = New-Object System.Text.ASCIIEncoding
$script:Backslash = [char]92
$script:RequiredFiles = @(
    'aip.exe',
    'scripts\Invoke-AipContract.ps1',
    'scripts\Invoke-KnownEventControls.ps1',
    'scripts\Invoke-T05Run.ps1',
    'scripts\Test-TraceResult.ps1',
    'scripts\allowlist.json',
    'tools\Procmon64.exe'
)

# smoke.py inputs for the harness file cases, byte-exact. Same table as Invoke-AipContract.ps1.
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

function Get-Sha256File {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Copies each pinned input into <staging>\fixtures, checking the source and the copy against its hash.
function Copy-Fixtures {
    param([string]$Root)
    if (-not [System.IO.Path]::IsPathRooted($FixtureSourceDir) -or -not (Test-Path -LiteralPath $FixtureSourceDir -PathType Container)) {
        throw 'FixtureSourceDir must be an existing absolute directory.'
    }
    $target = Join-Path $Root 'fixtures'
    if (Test-Path -LiteralPath $target) { throw 'StagingDir already contains fixtures; use a fresh staging directory.' }
    foreach ($name in @($script:FixtureSha256.Keys)) {
        $source = Join-Path $FixtureSourceDir $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Fixture source file missing: $name" }
        if ((Get-Sha256File $source) -ne $script:FixtureSha256[$name]) { throw "Fixture source file does not match its pinned SHA-256: $name" }
    }
    [void](New-Item -ItemType Directory -Path $target)
    foreach ($name in @($script:FixtureSha256.Keys)) {
        $copy = Join-Path $target $name
        Copy-Item -LiteralPath (Join-Path $FixtureSourceDir $name) -Destination $copy
        if ((Get-Sha256File $copy) -ne $script:FixtureSha256[$name]) { throw "Fixture copy does not match its pinned SHA-256: $name" }
    }
    return $script:FixtureSha256.Count
}

function Write-SumsFile {
    param([string]$Root)
    $lines = New-Object System.Collections.Generic.List[string]
    $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force)
    $relatives = @($files | ForEach-Object { $_.FullName.Substring($Root.Length).TrimStart($script:Backslash).Replace('\', '/') })
    [Array]::Sort($relatives, [StringComparer]::Ordinal)
    foreach ($relative in $relatives) {
        if ($relative -notmatch '^[\x21-\x7E]+$') { throw "Staging path must be printable ASCII without spaces: $relative" }
        $lines.Add((Get-Sha256File (Join-Path $Root ($relative.Replace('/', '\')))) + '  ' + $relative)
    }
    $sumsPath = Join-Path $Root 'SHA256SUMS'
    [System.IO.File]::WriteAllText($sumsPath, ([string]::Join("`n", $lines.ToArray()) + "`n"), $script:Ascii)
    return $lines.Count
}

function Initialize-IsoWriter {
    if ($null -ne ('AipIsoStreamWriter' -as [type])) { return }
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;

public static class AipIsoStreamWriter
{
    public static void Write(object comStream, string path, int blockSize, int totalBlocks)
    {
        IStream stream = (IStream)comStream;
        byte[] buffer = new byte[blockSize];
        using (FileStream file = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
        {
            for (int i = 0; i < totalBlocks; i++)
            {
                stream.Read(buffer, blockSize, IntPtr.Zero);
                file.Write(buffer, 0, blockSize);
            }
        }
    }
}
'@
}

function Invoke-Build {
    if (-not [System.IO.Path]::IsPathRooted($StagingDir) -or -not (Test-Path -LiteralPath $StagingDir -PathType Container)) {
        throw 'StagingDir must be an existing absolute directory.'
    }
    if (-not [System.IO.Path]::IsPathRooted($IsoPath)) { throw 'IsoPath must be an absolute path.' }
    if (Test-Path -LiteralPath $IsoPath) { throw 'IsoPath must not exist.' }
    $root = [System.IO.Path]::GetFullPath($StagingDir).TrimEnd($script:Backslash)
    $iso = [System.IO.Path]::GetFullPath($IsoPath)
    if ($iso.StartsWith($root + $script:Backslash, [StringComparison]::OrdinalIgnoreCase)) { throw 'IsoPath must be outside StagingDir.' }
    $isoParent = Split-Path -Parent $iso
    if (-not (Test-Path -LiteralPath $isoParent -PathType Container)) { throw 'IsoPath parent directory must exist.' }
    if (Test-Path -LiteralPath (Join-Path $root 'SHA256SUMS')) { throw 'StagingDir already contains SHA256SUMS; use a fresh staging directory.' }

    foreach ($relative in $script:RequiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $root $relative) -PathType Leaf)) { throw "Required staging file missing: $relative" }
    }
    $exeHash = Get-Sha256File (Join-Path $root 'aip.exe')
    if ($exeHash -ne $ExpectedExeSha256) { throw 'aip.exe hash does not match the expected aip.exe hash.' }

    $fixtureCount = Copy-Fixtures -Root $root
    $count = Write-SumsFile -Root $root
    Initialize-IsoWriter

    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $result = $null
    try {
        # 1 = ISO 9660, 2 = Joliet, 4 = UDF.
        $image.FileSystemsToCreate = 7
        $image.VolumeName = $VolumeName
        $image.Root.AddTree($root, $false)
        $result = $image.CreateResultImage()
        [AipIsoStreamWriter]::Write($result.ImageStream, $iso, $result.BlockSize, $result.TotalBlocks)
    } finally {
        if ($null -ne $result) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($result) }
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($image)
    }

    $isoHash = Get-Sha256File $iso
    [System.IO.File]::WriteAllText($iso + '.sha256', ($isoHash + '  ' + (Split-Path -Leaf $iso) + "`n"), $script:Ascii)
    Write-Host ("ISO written: {0} ({1} files listed in SHA256SUMS, {2} of them fixtures)" -f $iso, $count, $fixtureCount)
    Write-Host ("ISO SHA-256: {0}" -f $isoHash)
    return 0
}

$exitCode = 2
try {
    $exitCode = Invoke-Build
} catch {
    [Console]::Error.WriteLine('aip-transfer-iso: error: ' + $_.Exception.Message)
    $exitCode = 2
}
exit $exitCode
