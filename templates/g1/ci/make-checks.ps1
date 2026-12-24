<#
.SYNOPSIS
  Print a g1-checks-1 JSON document for `aip gate check` (PowerShell 5.1 compatible).

.DESCRIPTION
  Status: template, NOT_RUN against a real hosting service (tested only locally).

  Same contract as make-checks.sh. -OutFile <path> writes the document byte-identical to
  the make-checks.sh output (ASCII, i.e. UTF-8 without BOM, one LF at the end); a relative
  path resolves against the current PowerShell location. Use it whenever you want a file:
  PowerShell's own `>` re-encodes the success stream (Windows PowerShell 5.1 writes UTF-16
  with CRLF). Without -OutFile the document is written to the success stream as one string.
    HeadTree  40 lowercase hex: `git rev-parse <head>^{tree}` (subject "headTree").
    Checks    checkId=outcome pairs. checkId must match ^[a-z0-9][a-z0-9._-]{0,63}$,
              outcome is passed | failed | skipped | not_run | unknown.
  Only the CI platform's own job conclusions may be passed in, never anything a file
  in the change claims about itself (ADR-018 section 1). Duplicate ids and any
  malformed argument exit non-zero without printing a document.

.EXAMPLE
  ./make-checks.ps1 -OutFile checks.json <headTree> unit-tests=passed lint=failed
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$HeadTree,
  [Parameter()][string]$OutFile = '',
  [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Checks
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

try {
  if ($HeadTree -cnotmatch '^[0-9a-f]{40}$') { throw 'headTree must be 40 lowercase hex characters' }
  $outcomes = @('passed', 'failed', 'skipped', 'not_run', 'unknown')
  $seen = @{}
  $entries = New-Object 'System.Collections.Generic.List[string]'
  foreach ($arg in @($Checks)) {
    if ($null -eq $arg) { continue }
    $eq = $arg.IndexOf('=')
    if ($eq -lt 0) { throw ('argument is not checkId=outcome: ' + $arg) }
    $id = $arg.Substring(0, $eq)
    $outcome = $arg.Substring($eq + 1)
    if ($id -cnotmatch '^[a-z0-9][a-z0-9._-]{0,63}$') { throw 'invalid checkId (expected ^[a-z0-9][a-z0-9._-]{0,63}$)' }
    if ($outcomes -cnotcontains $outcome) { throw ('invalid outcome for ' + $id + ' (expected passed|failed|skipped|not_run|unknown)') }
    if ($seen.ContainsKey($id)) { throw ('duplicate checkId: ' + $id) }
    $seen[$id] = $true
    $entries.Add('{"checkId":"' + $id + '","outcome":"' + $outcome + '"}')
  }
  $outPath = if ($OutFile -ne '') { $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutFile) } else { '' }
  $json = '{"schemaVersion":"g1-checks-1","headTree":"' + $HeadTree + '","results":[' + ($entries -join ',') + ']}' + "`n"
  if ($OutFile -ne '') {
    # Exact bytes (ASCII, so also UTF-8 without BOM; LF), byte-identical to the .sh output.
    [System.IO.File]::WriteAllBytes($outPath, [System.Text.Encoding]::ASCII.GetBytes($json))
  }
  else {
    # The success stream; PowerShell adds the line terminator and picks the encoding of `>`.
    Write-Output $json.Substring(0, $json.Length - 1)
  }
}
catch {
  [System.Console]::Error.WriteLine('make-checks: ' + $_.Exception.Message)
  exit 1
}
