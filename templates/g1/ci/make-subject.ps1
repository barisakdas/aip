<#
.SYNOPSIS
  Print a g1-subject-1 JSON document for `aip gate check` (PowerShell 5.1 compatible).

.DESCRIPTION
  Status: template, NOT_RUN against a real hosting service (tested only on a local
  throwaway git repository).

  Same contract as make-subject.sh: one line of ASCII JSON (every non-ASCII character is
  written as a \uXXXX escape). Exit 0 on success, non-zero on ANY problem (fail closed;
  nothing partial is printed or written). Needs only git and PowerShell 5.1.

  -OutFile <path> writes the document byte-identical to the make-subject.sh output
  (ASCII, i.e. UTF-8 without BOM, one LF at the end). Use it whenever you want a file:
  PowerShell's own `>` re-encodes the success stream (Windows PowerShell 5.1 writes
  UTF-16 with CRLF), and the gate needs the exact bytes. Without -OutFile the document
  is written to the success stream as one string (for `$s = ./make-subject.ps1 ...`).
  Relative -OutFile and RepoDir paths resolve against the current PowerShell location.
  The output does not depend on the console code page (437, 65001, ...), on
  [Console]::InputEncoding/OutputEncoding or on $OutputEncoding: nothing is piped into git
  and git's output is read as raw bytes (checked with 0, 1, 2 and 5 approval files and file
  names with spaces, Turkish characters and emoji under code pages 437 and 65001).

  Run this in the TRUSTED CI job. It only reads the head checkout through git. Keep
  the output file OUTSIDE RepoDir, otherwise it makes the tree dirty (SUBJ-DIRTY).

  -Actor (required, one or more): platform identities of the people behind the change,
  for example github:alice. Each must match ^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$. The
  pipeline passes the PR owner, all authenticated pushers and both platform-mapped
  accounts per commit. Stop on missing mappings. Raw git fields can be forged.
  Output field "actors" is the unique, sorted (ordinal) list; the gate uses it for
  separation of duties.

  contentTree = head tree with the signed approval files removed. ONLY index entries
  whose path is exactly .ai/changes/<one segment>/approvals/<name>.json, <name> matching
  [a-z0-9][a-z0-9._-]{0,63}, that are regular files (mode 100644 or 100755; not a
  symlink 120000, not a gitlink 160000) are removed. Everything else under approvals/
  stays in contentTree.

  changedPaths comes from `git diff --name-status -z --no-renames <mergebase>..<head>`.
  With --no-renames a rename is D (old path) + A (new path), so a file moved out of a
  protected directory is still seen. Statuses other than A M D T make this script fail.
  The checkout needs full history so that the merge base can be computed.

  commits lists, oldest first, every commit of `git rev-list --reverse --topo-order
  <mergebase>..<head>` as {"commit":"<40 hex>","changedPaths":[...]}. The paths of one
  commit come from `git diff-tree -r --no-commit-id --name-status -z --no-renames
  --no-ext-diff <commit>^1 <commit>` (always against the FIRST parent, also for a merge
  commit), parsed and escaped exactly like changedPaths. "commits" is the last output
  field. The last element must be headCommit. An empty range or more than 2000 commits
  fails the script. The checkout needs full history for this too.
  Performance: one git diff-tree per commit, so the cost grows linearly with the number
  of commits in the pull request (at most 2000).

.EXAMPLE
  ./make-subject.ps1 -Actor github:alice,github:bob -OutFile subject.json <baseSha> <headSha> head
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$BaseRev,
  [Parameter(Mandatory = $true, Position = 1)][string]$HeadRev,
  [Parameter(Position = 2)][string]$RepoDir = '.',
  [Parameter()][string[]]$Actor = @(),
  [Parameter()][string]$OutFile = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function ConvertTo-ProcessArgument([string]$Value) {
  if ($Value -eq '') { return '""' }
  if ($Value -notmatch '[\s"]') { return $Value }
  $s = $Value -replace '(\\*)"', '$1$1\"'
  $s = $s -replace '(\\+)$', '$1$1'
  return '"' + $s + '"'
}

# Runs git and returns stdout as raw bytes. Throws when git exits non-zero.
# Encoding safety: nothing is ever written to git's standard input (Windows PowerShell 5.1 starts a
# redirected stdin with the console input encoding and, for UTF-8 / code page 65001, writes a BOM into
# it before any byte of ours), and stdout is read as raw bytes from the base stream, never decoded with
# [Console]::OutputEncoding. Arguments travel as UTF-16 through CreateProcess, which Git for Windows
# turns into UTF-8. So the console code page and $OutputEncoding change nothing.
function Invoke-GitBytes([string[]]$GitArgs, [hashtable]$GitEnv = @{}) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  foreach ($k in $GitEnv.Keys) { $psi.EnvironmentVariables[$k] = [string]$GitEnv[$k] }
  $psi.FileName = 'git'
  $psi.Arguments = (($GitArgs | ForEach-Object { ConvertTo-ProcessArgument $_ }) -join ' ')
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $p = New-Object System.Diagnostics.Process
  $p.StartInfo = $psi
  [void]$p.Start()
  $errTask = $p.StandardError.ReadToEndAsync()
  $ms = New-Object System.IO.MemoryStream
  $p.StandardOutput.BaseStream.CopyTo($ms)
  $p.WaitForExit()
  $err = $errTask.Result
  if ($p.ExitCode -ne 0) {
    throw ('git ' + ($GitArgs -join ' ') + ' failed (exit ' + $p.ExitCode + '): ' + $err.Trim())
  }
  return , $ms.ToArray()
}

function Get-GitObjectId([string[]]$GitArgs, [string]$What, [hashtable]$GitEnv = @{}) {
  $bytes = Invoke-GitBytes $GitArgs $GitEnv
  $text = [System.Text.Encoding]::ASCII.GetString($bytes).Trim()
  if ($text -notmatch '^[0-9a-f]{40}$') {
    throw ('unexpected object id for ' + $What + ' (only 40 hex SHA-1 ids are supported)')
  }
  return $text
}

function ConvertTo-JsonPathString([string]$Text) {
  $sb = New-Object System.Text.StringBuilder
  foreach ($ch in $Text.ToCharArray()) {
    $c = [int]$ch
    if ($c -eq 34) { [void]$sb.Append('\"') }
    elseif ($c -eq 92) { [void]$sb.Append('\\') }
    elseif ($c -lt 32 -or $c -ge 127) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
    else { [void]$sb.Append($ch) }
  }
  return $sb.ToString()
}

# Parses a NUL-delimited name-status stream (status, path, status, path, ...) into a
# JSON array text of {"status","path"} objects. Strict UTF-8; fails closed.
function ConvertTo-ChangedPathsJson([byte[]]$Raw) {
  $fields = New-Object 'System.Collections.Generic.List[byte[]]'
  $start = 0
  while ($start -lt $Raw.Length) {
    $nul = [System.Array]::IndexOf($Raw, [byte]0, $start)
    if ($nul -lt 0) { throw 'truncated git output (no final NUL)' }
    $len = $nul - $start
    $f = New-Object byte[] $len
    [System.Array]::Copy($Raw, $start, $f, 0, $len)
    $fields.Add($f)
    $start = $nul + 1
  }
  if ($fields.Count % 2 -ne 0) { throw 'truncated git output (status without path)' }

  $utf8 = New-Object System.Text.UTF8Encoding($false, $true)   # strict: invalid UTF-8 throws
  $entries = New-Object 'System.Collections.Generic.List[string]'
  for ($i = 0; $i -lt $fields.Count; $i += 2) {
    $st = $fields[$i]
    if ($st.Length -ne 1) { throw 'malformed status field' }
    switch ($st[0]) {
      65 { $letter = 'A' }
      77 { $letter = 'M' }
      68 { $letter = 'D' }
      84 { $letter = 'T' }
      default { throw 'unsupported change status (only A M D T are allowed)' }
    }
    $pathBytes = $fields[$i + 1]
    if ($pathBytes.Length -eq 0) { throw 'empty path' }
    $pathText = $utf8.GetString($pathBytes)
    $entries.Add('{"status":"' + $letter + '","path":"' + (ConvertTo-JsonPathString $pathText) + '"}')
  }
  return '[' + ($entries -join ',') + ']'
}

try {
  if ($BaseRev.StartsWith('-') -or $HeadRev.StartsWith('-')) { throw 'invalid revision' }
  if ($null -eq $Actor -or @($Actor).Count -eq 0) {
    throw 'at least one -Actor is required (platform identity, for example github:alice)'
  }
  $actorSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
  # powershell -File passes `-Actor a,b` as ONE string "a,b"; a comma is never valid in an
  # actor, so splitting on it is safe and an empty piece fails the validation below.
  $actorValues = New-Object 'System.Collections.Generic.List[string]'
  foreach ($raw in @($Actor)) { foreach ($piece in ([string]$raw).Split(',')) { $actorValues.Add($piece) } }
  foreach ($a in $actorValues) {
    if ($null -eq $a -or $a -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\z') { throw 'invalid -Actor value' }
    [void]$actorSet.Add($a)
  }
  $actorList = New-Object 'System.Collections.Generic.List[string]' (, $actorSet)
  $actorList.Sort([System.StringComparer]::Ordinal)
  $actorsJson = (($actorList | ForEach-Object { '"' + $_ + '"' }) -join ',')
  # git -C resolves against the process working directory, which PowerShell does not move
  # with Set-Location: resolve both paths against the PowerShell location first.
  $repoPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($RepoDir)
  $outPath = if ($OutFile -ne '') { $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutFile) } else { '' }
  $g = @('-C', $repoPath)

  $baseCommit = Get-GitObjectId ($g + @('rev-parse', '--verify', '--end-of-options', ($BaseRev + '^{commit}'))) 'base commit'
  $headCommit = Get-GitObjectId ($g + @('rev-parse', '--verify', '--end-of-options', ($HeadRev + '^{commit}'))) 'head commit'
  $headTree = Get-GitObjectId ($g + @('rev-parse', '--verify', '--end-of-options', ($headCommit + '^{tree}'))) 'head tree'
  $mergeBase = Get-GitObjectId ($g + @('merge-base', $baseCommit, $headCommit)) 'merge base'

  # contentTree: head tree with every .ai/changes/<id>/approvals/ tree removed, built in
  # a temporary index file (real index and working tree are never touched).
  $tmpIndex = Join-Path ([System.IO.Path]::GetTempPath()) ('g1-index-' + [guid]::NewGuid().ToString('N'))
  try {
    $ienv = @{ GIT_INDEX_FILE = $tmpIndex }
    [void](Invoke-GitBytes ($g + @('read-tree', $headCommit)) $ienv)
    # Entries are "<mode> <sha> <stage><TAB><path>" separated by NUL. Remove ONLY exact
    # matches of the strict approval-file pattern (regular files, stage 0).
    $indexBytes = Invoke-GitBytes ($g + @('ls-files', '-s', '-z')) $ienv
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $approvalPattern = '^100(644|755) [0-9a-f]{40} 0\t\.ai/changes/[A-Za-z0-9._-]+/approvals/[a-z0-9][a-z0-9._-]{0,63}\.json\z'
    $removePaths = New-Object 'System.Collections.Generic.List[string]'
    $pos = 0
    while ($pos -lt $indexBytes.Length) {
      $nul = [System.Array]::IndexOf($indexBytes, [byte]0, $pos)
      if ($nul -lt 0) { throw 'truncated git ls-files output' }
      $entry = $latin1.GetString($indexBytes, $pos, $nul - $pos)
      $pos = $nul + 1
      if ($entry -cmatch $approvalPattern) {
        # The pattern admits only ASCII letters, digits, ".", "_", "-" and "/": no quoting or
        # encoding question arises when the path is passed as an argument.
        $removePaths.Add($entry.Substring($entry.IndexOf("`t") + 1))
      }
    }
    # Paths as arguments (after "--", so none is read as an option), in batches far below the
    # Windows command-line limit; never through stdin (see Invoke-GitBytes).
    for ($i = 0; $i -lt $removePaths.Count; $i += 100) {
      $batch = $removePaths.GetRange($i, [Math]::Min(100, $removePaths.Count - $i)).ToArray()
      [void](Invoke-GitBytes ($g + @('update-index', '--force-remove', '--') + $batch) $ienv)
    }
    $contentTree = Get-GitObjectId ($g + @('write-tree')) 'content tree' $ienv
  }
  finally {
    foreach ($f in @($tmpIndex, ($tmpIndex + '.lock'))) {
      if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
  }

  $statusBytes = Invoke-GitBytes ($g + @('status', '--porcelain'))
  $dirty = if ($statusBytes.Length -gt 0) { 'true' } else { 'false' }

  $diff = Invoke-GitBytes ($g + @('diff', '--name-status', '-z', '--no-renames', '--no-ext-diff', ($mergeBase + '..' + $headCommit)))

  $changedPathsJson = ConvertTo-ChangedPathsJson $diff

  # commits: one element per commit of mergeBase..head, oldest first.
  $revBytes = Invoke-GitBytes ($g + @('rev-list', '--reverse', '--topo-order', ($mergeBase + '..' + $headCommit)))
  $revText = [System.Text.Encoding]::ASCII.GetString($revBytes)
  $commitIds = @($revText.Split("`n") | Where-Object { $_ -ne '' })
  if ($commitIds.Count -lt 1) { throw 'no commits between the merge base and the head' }
  if ($commitIds.Count -gt 2000) { throw 'more than 2000 commits in the range' }
  $commitEntries = New-Object 'System.Collections.Generic.List[string]'
  foreach ($c in $commitIds) {
    if ($c -notmatch '^[0-9a-f]{40}$') { throw 'unexpected commit id' }
    $cdiff = Invoke-GitBytes ($g + @('diff-tree', '-r', '--no-commit-id', '--name-status', '-z', '--no-renames', '--no-ext-diff', ($c + '^1'), $c))
    $commitEntries.Add('{"commit":"' + $c + '","changedPaths":' + (ConvertTo-ChangedPathsJson $cdiff) + '}')
  }
  if ($commitIds[$commitIds.Count - 1] -ne $headCommit) { throw 'the last commit of the range is not the head commit' }

  $json = '{"schemaVersion":"g1-subject-1","baseCommit":"' + $baseCommit + '","headCommit":"' + $headCommit +
    '","headTree":"' + $headTree + '","contentTree":"' + $contentTree + '","actors":[' + $actorsJson + '],"dirty":' + $dirty + ',"changedPaths":' + $changedPathsJson + ',"commits":[' + ($commitEntries -join ',') + ']}' + "`n"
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
  [System.Console]::Error.WriteLine('make-subject: ' + $_.Exception.Message)
  exit 1
}
