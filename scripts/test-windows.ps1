. (Join-Path $PSScriptRoot 'windows-test-command.ps1')
& go test (Get-WindowsTestExecArgument) @args
exit $LASTEXITCODE
