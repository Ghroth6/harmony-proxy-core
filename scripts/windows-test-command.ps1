function Get-WindowsTestExecArgument {
    # go test splits the -exec value itself. Quote each path for that parser.
    $shell = Join-Path $PSHOME 'pwsh.exe'
    $launcher = Join-Path $PSScriptRoot 'windows-test-exec.ps1'
    return ('-exec="{0}" -NoLogo -NoProfile -File "{1}"' -f $shell, $launcher)
}
