# Used by go test -exec and by fixtures built with go test -c.
# Keep the test process in its package working directory and pass arguments through.
$ErrorActionPreference = 'Stop'
$role = ''
$arguments = @($args)
if ($arguments.Count -ge 2 -and $arguments[0] -ceq '--role') {
    $role = $arguments[1]
    if ($role -cnotmatch '^[a-z][a-z0-9-]{0,39}$') { throw "Invalid fixture role: $role" }
    $arguments = @($arguments | Select-Object -Skip 2)
}
if (!$arguments.Count) { throw 'Expected a Windows Go executable and optional arguments.' }
$source = (Get-Item -LiteralPath $arguments[0]).FullName
$info = @(& go version -m $source)
if ($LASTEXITCODE -ne 0) { throw "Could not read Go build information from $source" }
$identity = @($info | Select-String '^\s*path\s+(\S+)\s*$')
if ($identity.Count -ne 1) { throw "Missing Go package path in $source" }
$package = $identity[0].Matches[0].Groups[1].Value
$parts = $package.Split('/')
foreach ($part in $parts) {
    if ($part -notmatch '^[A-Za-z0-9_-][A-Za-z0-9._~-]*$' -or $part.EndsWith('.')) {
        throw "Invalid executable package path: $package"
    }
}
if ($package -ceq 'command-line-arguments' -and !$role) { throw 'Supply --role NAME for a standalone Go fixture.' }

$root = & git -C $PSScriptRoot config --local --path --get clashoh.windowsHostBin
if ($LASTEXITCODE -eq 1) {
    $root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'clashoh/host-bin/windows'
} elseif ($LASTEXITCODE -ne 0) { throw 'Cannot read the core repository host binary directory.' }
if (![IO.Path]::IsPathFullyQualified($root)) { throw 'clashoh.windowsHostBin must be an absolute path.' }
$directory = Join-Path $root ($package -creplace '\.test$', '')
if ($role) { $directory = Join-Path $directory $role }
$null = [IO.Directory]::CreateDirectory($directory)
$executable = Join-Path $directory ($parts[-1] + '.exe')

# All worktrees hold the same file lock until the child exits. Windows releases
# the handle on process exit, including interruption. Different packages run in parallel.
$lockPath = Join-Path $directory 'run.lock'
$deadline = [DateTime]::UtcNow.AddMinutes(10)
while ($true) {
    try {
        $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
        break
    } catch [IO.IOException] {
        if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 32,33 -or [DateTime]::UtcNow -ge $deadline) { throw }
        Start-Sleep -Milliseconds 150
    }
}
$previousFixtureBin = $env:CLASHOH_WINDOWS_FIXTURE_BIN
try {
    if ($source -ine $executable) { [IO.File]::Copy($source, $executable, $true) }
    $env:CLASHOH_WINDOWS_FIXTURE_BIN = Join-Path $root 'fixtures'
    $childArguments = @($arguments | Select-Object -Skip 1)
    & $executable @childArguments
    $code = $LASTEXITCODE
} finally {
    $env:CLASHOH_WINDOWS_FIXTURE_BIN = $previousFixtureBin
    $lock.Dispose()
}
exit $code
