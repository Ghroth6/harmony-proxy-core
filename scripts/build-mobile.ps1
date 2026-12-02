[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$OHOSGo,
  [Parameter(Mandatory)][string]$NativeSdk,
  [Parameter(Mandatory)][string]$ModuleCache,
  [Parameter(Mandatory)][string]$ToolchainBuildReceipt,
  [ValidateSet('arm64-v8a','x86_64')][string]$Architecture='arm64-v8a',
  [string]$BuildCache,
  [string]$ApplicationBridge,
  [string]$RunRoot
)
$ErrorActionPreference = 'Stop'
$Architecture=$Architecture.ToLowerInvariant()
$core = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$revision = git -C $core rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify core source' }
if (@(git -C $core status --porcelain=v1 --untracked-files=all).Count) { throw 'Commit core source before building' }
$upstreamRevision=(Get-Content -LiteralPath (Join-Path $core 'mobile/validation/upstream-revision.txt') -Raw).Trim()
if ($upstreamRevision -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid fixed Mihomo revision' }
git -C $core merge-base --is-ancestor $upstreamRevision $revision
if ($LASTEXITCODE -ne 0) { throw 'Core source does not descend from the fixed Mihomo revision' }
$coreVersion='alpha-'+$upstreamRevision.Substring(0,8)
$bridgeRevision=$null; $bridgeTree=$null; $bridgeRoot=$null; $bridgeRelative=$null
if ($ApplicationBridge) {
  $bridge=(Resolve-Path -LiteralPath $ApplicationBridge).Path
  $bridgeRoot=git -C $bridge rev-parse --show-toplevel
  if ($LASTEXITCODE -ne 0) { throw 'Application bridge must belong to a Git repository' }
  $bridgeRelative=[IO.Path]::GetRelativePath($bridgeRoot,$bridge).Replace('\','/')
  if (@(git -C $bridgeRoot status --porcelain=v1 --untracked-files=all -- $bridgeRelative).Count) { throw 'Commit application bridge before building' }
  $bridgeRevision=git -C $bridgeRoot rev-parse HEAD
  $bridgeTree=git -C $bridgeRoot rev-parse ('HEAD:'+$bridgeRelative)
  if ($LASTEXITCODE -ne 0) { throw 'Application bridge is not tracked' }
  $bridgeModule=@(Get-Content -LiteralPath (Join-Path $bridge 'go.mod') | Where-Object { $_ -match '^module ' })
  if ($bridgeModule.Count -ne 1) { throw 'Cannot identify application bridge module' }
  $bridgeModule=$bridgeModule[0].Substring(7).Trim()
}
$go = (Resolve-Path -LiteralPath $OHOSGo).Path
$env:GOENV='off'; $env:GOTOOLCHAIN='local'; $env:GOWORK='off'; $env:GOFLAGS=''; $env:GOEXPERIMENT=''
$goVersion=& $go version
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify OHOS Go version' }
$goRoot=& $go env GOROOT
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify OHOS Go root' }
$goToolDir=& $go env GOTOOLDIR
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify OHOS Go tools' }
$goSourceTreeRevision=git -C $goRoot rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify OHOS Go source tree' }
if (@(git -C $goRoot status --porcelain=v1 --untracked-files=all).Count) { throw 'Commit OHOS Go source tree before core compilation' }
$goHash=(Get-FileHash -LiteralPath $go -Algorithm SHA256).Hash.ToLowerInvariant()
$goTools=[ordered]@{}
foreach ($tool in Get-ChildItem -LiteralPath $goToolDir -Filter '*.exe' -File | Sort-Object Name) {
  $goTools[$tool.Name]=(Get-FileHash -LiteralPath $tool.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
foreach ($name in @('compile.exe','asm.exe','link.exe','cgo.exe')) {
  if (!$goTools.Contains($name)) { throw ('OHOS Go tool is missing: '+$name) }
}
$toolchainReceiptPath=(Resolve-Path -LiteralPath $ToolchainBuildReceipt).Path
$toolchainIdentity=Get-Content -LiteralPath $toolchainReceiptPath -Raw | ConvertFrom-Json
if (!$toolchainIdentity.sourceRevision -or $toolchainIdentity.goSha256 -ine $goHash) { throw 'OHOS Go does not match its toolchain build receipt' }
foreach ($name in $goTools.Keys) {
  if ($toolchainIdentity.toolSha256.$name -ine $goTools[$name]) { throw ('OHOS Go tool does not match its build receipt: '+$name) }
}
$toolchainBuildRevision=$toolchainIdentity.sourceRevision
$toolchainReceiptHash=(Get-FileHash -LiteralPath $toolchainReceiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sdk = (Resolve-Path -LiteralPath $NativeSdk).Path
$cache = (Resolve-Path -LiteralPath $ModuleCache).Path
$goArch=if ($Architecture -eq 'x86_64') { 'amd64' } else { 'arm64' }
$compilerTarget=if ($Architecture -eq 'x86_64') { 'x86_64-linux-ohos' } else { 'aarch64-linux-ohos' }
$elfMachine=if ($Architecture -eq 'x86_64') { 62 } else { 183 }
if (!$BuildCache) { $BuildCache=Join-Path $core ('local/cache/go-native/'+$Architecture) }
$buildCachePath=[IO.Path]::GetFullPath($BuildCache)
if (!$RunRoot) { $RunRoot=Join-Path $core ('local/runs/mobile-' + (Get-Date -AsUTC -Format 'yyyyMMddTHHmmssfffffffZ')) }
$stage=[IO.Path]::GetFullPath($RunRoot)
if (Test-Path -LiteralPath $stage) { throw 'Use a new run directory to preserve build evidence' }
New-Item -ItemType Directory -Path $stage,(Join-Path $stage 'tmp') | Out-Null
$toolchainReceiptCopy=Join-Path $stage 'toolchain-build-receipt.json'
Copy-Item -LiteralPath $toolchainReceiptPath -Destination $toolchainReceiptCopy
if ((Get-FileHash -LiteralPath $toolchainReceiptCopy -Algorithm SHA256).Hash -ine $toolchainReceiptHash) { throw 'Toolchain build receipt changed before core compilation' }
# The driver requests Go 1.24 without rewriting upstream go.mod. Replacements
# in a replaced dependency are not inherited; preserve this authoritative root
# replacement explicitly, rather than importing any old wrapper module graph.
$replacements = @(Get-Content -LiteralPath (Join-Path $core 'go.mod') | Where-Object { $_ -match '^replace\s' })
if ($replacements.Count -ne 1 -or $replacements[0] -notmatch '^replace google\.golang\.org/protobuf => ') {
  throw 'Review core module replacements before using this driver'
}
@"
module mobile-build

go 1.24

require github.com/metacubex/mihomo v1.0.0
replace github.com/metacubex/mihomo => "$($core.Replace('\','/'))"
$($replacements[0])
"@ | Set-Content -LiteralPath (Join-Path $stage 'go.mod') -Encoding utf8NoBOM
Copy-Item -LiteralPath (Join-Path $core 'go.sum') -Destination (Join-Path $stage 'go.sum')
$package='github.com/metacubex/mihomo/cmd/mobile'
if ($ApplicationBridge) {
  @("require $bridgeModule v0.0.0", ('replace '+$bridgeModule+' => "'+$bridge.Replace('\','/')+'"')) |
    Add-Content -LiteralPath (Join-Path $stage 'go.mod') -Encoding utf8NoBOM
  $package=$bridgeModule+'/cmd/library'
}
$env:GOOS='linux'; $env:GOARCH=$goArch; $env:CGO_ENABLED='1'; $env:GOMAXPROCS='4'
$env:GOAMD64='v1'
$env:GOMODCACHE=$cache; $env:GOCACHE=$buildCachePath
$env:GOPROXY='off'; $env:GOSUMDB='off'; $env:GOTMPDIR=Join-Path $stage 'tmp'
$env:TMP=$env:GOTMPDIR; $env:TEMP=$env:GOTMPDIR
$env:CC=Join-Path $sdk 'llvm/bin/clang.exe'; $env:CXX=Join-Path $sdk 'llvm/bin/clang++.exe'
$sysroot=(Join-Path $sdk 'sysroot').Replace([IO.Path]::DirectorySeparatorChar, '/')
if ($sysroot -match '\s') { throw 'Use the existing repo-local sdk-native junction; cgo SDK path must not contain spaces' }
$env:CGO_CFLAGS="--target=$compilerTarget --sysroot=$sysroot -D__MUSL__ -fPIC"
$env:CGO_LDFLAGS="--target=$compilerTarget --sysroot=$sysroot"
# Both OHOS architectures require the fork's dynamic TLS mode. The actual ELF
# gate below rejects a compiler that accepts this flag but still emits IE TLS.
$tlsArguments=@('-tlsmodegd')
$buildTags='ohos foss with_gvisor cmfa no_fake_tcp'
$icmpSocket = & (Join-Path $PSScriptRoot 'prepare-ohos-sing-tun.ps1') -Go $go -Stage $stage
$linkerFlags="-X github.com/metacubex/mihomo/mobile/validation.SourceRevision=$revision -X github.com/metacubex/mihomo/constant.Version=$coreVersion"
$arguments=@('build','-p=4','-buildvcs=false','-mod=mod')+$tlsArguments+@('-buildmode','c-shared','-tags',$buildTags,
  '-ldflags',$linkerFlags,
  '-o','libcb_validation.so',$package)
$caPath='component/ca/ca-certificates.crt'
$caFile=Get-Item -LiteralPath (Join-Path $core $caPath)
$embeddedCa=[ordered]@{
  sourceRevision=$revision; path=$caPath; bytes=$caFile.Length
  sha256=(Get-FileHash -LiteralPath $caFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
[ordered]@{ sourceRevision=$revision; upstreamRevision=$upstreamRevision; coreVersion=$coreVersion
  architecture=$Architecture; goOs='linux'; goArch=$goArch; compilerTarget=$compilerTarget;
  applicationSourceRevision=$bridgeRevision; applicationBridgeTree=$bridgeTree; applicationBridge=$ApplicationBridge;
  embeddedCa=$embeddedCa; bundledGeoAssets=@();
  arguments=$arguments; icmpSocket=$icmpSocket; cflags=$env:CGO_CFLAGS; ldflags=$env:CGO_LDFLAGS; goVersion=$goVersion; buildCache=$buildCachePath;
  sourceTreeRevisionAtCoreBuild=$goSourceTreeRevision; toolchainBuildRevision=$toolchainBuildRevision;
  toolchainBuildReceipt=$toolchainReceiptPath; toolchainBuildReceiptSha256=$toolchainReceiptHash; toolchainBuildReceiptCopy=$toolchainReceiptCopy; goSha256=$goHash; goToolSha256=$goTools;
  scope='Requested real OHOS core compilation; no successful artifact established yet' } |
  ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $stage 'inputs.json') -Encoding utf8NoBOM
# Check the target file selection, not the Windows host's implicit !linux stub.
& $go -C $stage list -mod=mod -tags $buildTags -json github.com/metacubex/mihomo/transport/hysteria/conns/faketcp > (Join-Path $stage 'faketcp-source.json')
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify target fake-TCP sources' }
$fakeTcpSource=Get-Content -LiteralPath (Join-Path $stage 'faketcp-source.json') -Raw | ConvertFrom-Json
if ($fakeTcpSource.GoFiles -cnotcontains 'tcp_stub.go' -or $fakeTcpSource.GoFiles -ccontains 'tcp_linux.go') { throw 'OHOS build must select the upstream no_fake_tcp stub' }
& $go -C $stage @arguments *> (Join-Path $stage 'build.log')
if ($LASTEXITCODE -ne 0) { throw "Mobile core build failed; inspect $stage/build.log" }
& $go -C $stage list -mod=mod -m -json all > (Join-Path $stage 'modules.json')
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the compiled core module graph' }
if ((git -C $core rev-parse HEAD) -cne $revision -or @(git -C $core status --porcelain=v1 --untracked-files=all).Count) { throw 'Core source changed during compilation' }
if ($ApplicationBridge -and ((git -C $bridgeRoot rev-parse ('HEAD:'+$bridgeRelative)) -cne $bridgeTree -or
    @(git -C $bridgeRoot status --porcelain=v1 --untracked-files=all -- $bridgeRelative).Count)) { throw 'Application bridge changed during compilation' }
if ((Get-FileHash -LiteralPath $go -Algorithm SHA256).Hash -ine $goHash) { throw 'OHOS Go changed during core compilation' }
foreach ($name in $goTools.Keys) {
  if ((Get-FileHash -LiteralPath (Join-Path $goToolDir $name) -Algorithm SHA256).Hash -ine $goTools[$name]) { throw ('OHOS Go tool changed during core compilation: '+$name) }
}
$library=Join-Path $stage 'libcb_validation.so'
$elfOutput=Join-Path $stage 'libcb_validation.so.elf.txt'
$elfIdentity=& (Join-Path $PSScriptRoot 'check-mobile-elf.ps1') -Library $library -NativeSdk $sdk -Architecture $Architecture -ElfOutput $elfOutput
$elf=Get-Content -LiteralPath $elfOutput
$needed=@(foreach ($line in $elf) {
  if ($line -match '\(NEEDED\).*\[([^\]]+)\]') { $Matches[1] }
})
$nm=Join-Path $sdk 'llvm/bin/llvm-nm.exe'
$symbolPath=Join-Path $stage 'core-symbols.txt'
& $nm --dynamic $library > $symbolPath
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect core library dynamic symbols' }
$symbols=Get-Content -LiteralPath $symbolPath
$exports=@('cb_abi_version_v1','cb_core_identity_v1','cb_validate_v1','cb_free_v1',
  'cb_protection_register_v1','cb_protection_unregister_v1','cb_protection_probe_v1','cb_protection_probe_observation_v1',
  'cb_vpn_start_v1','cb_proxy_start_v1','cb_vpn_stop_v1','cb_vpn_query_v1','cb_run_traffic_v1','cb_run_reload_v1','cb_run_mode_v1',
  'cb_subscription_fetch_v1','cb_subscription_fetch_with_consent_v1','cb_subscription_cancel_v1','cb_profile_prepare_v1','cb_profile_prepare_scoped_v1','cb_age_open_v1','cb_age_key_v1',
  'cb_network_contract_version_v1','cb_network_submit_v1','cb_provider_resources_v1','cb_run_inspection_v1','cb_geo_file_v1','cb_geo_adopt_v1')
foreach ($symbol in $exports) {
  if (!($symbols -match ('\bT '+$symbol+'$'))) { throw "Core library does not export $symbol" }
}
if ($symbols -match '\bU\s+[^\s]+/[^\s]+$') { throw 'Core library contains unresolved Go module symbols' }
[ordered]@{
  sourceRevision=$revision; upstreamRevision=$upstreamRevision; coreVersion=$coreVersion; abiVersion=1; library=$library
  applicationSourceRevision=$bridgeRevision; applicationBridgeTree=$bridgeTree; applicationBridge=$ApplicationBridge
  dynamicDependencies=$needed; requiredExports=$exports
  embeddedCa=$embeddedCa; bundledGeoAssets=@()
  architecture=$Architecture; goOs='linux'; goArch=$goArch; compilerTarget=$compilerTarget; elfMachine=$elfMachine; goAmd64=$env:GOAMD64
  librarySha256=(Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash.ToLowerInvariant()
  goVersion=$goVersion; goSha256=$goHash; goToolSha256=$goTools; goRoot=$goRoot; goToolDir=$goToolDir
  sourceTreeRevisionAtCoreBuild=$goSourceTreeRevision; toolchainBuildRevision=$toolchainBuildRevision;
  toolchainBuildReceipt=$toolchainReceiptPath; toolchainBuildReceiptSha256=$toolchainReceiptHash; toolchainBuildReceiptCopy=$toolchainReceiptCopy; tls=$elfIdentity.tls
  clangSha256=(Get-FileHash -LiteralPath $env:CC -Algorithm SHA256).Hash
  readelfSha256=$elfIdentity.readelfSha256
  buildCache=$buildCachePath; goFlags=$env:GOFLAGS; goMaxProcs=$env:GOMAXPROCS
  sdk=(Get-Content -LiteralPath (Join-Path $sdk 'oh-uni-package.json') -Raw | ConvertFrom-Json)
  arguments=$arguments; cflags=$env:CGO_CFLAGS; ldflags=$env:CGO_LDFLAGS
  fakeTcpGoFiles=$fakeTcpSource.GoFiles; icmpSocket=$icmpSocket
  moduleSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'go.mod') -Algorithm SHA256).Hash
  sumSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'go.sum') -Algorithm SHA256).Hash
  moduleGraphSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'modules.json') -Algorithm SHA256).Hash
  scope=($Architecture+' OHOS compile only; runtime loading, target behavior and side effects unverified')
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $stage 'build-inputs.json') -Encoding utf8NoBOM
Write-Output $library
