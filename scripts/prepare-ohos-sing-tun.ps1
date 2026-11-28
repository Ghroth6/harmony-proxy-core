[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Go,
  [Parameter(Mandatory)][string]$Stage
)
$ErrorActionPreference = 'Stop'
$moduleName = 'github.com/metacubex/sing-tun'
$dependencyJson = & $Go -C $Stage list -mod=mod -m -json $moduleName
if ($LASTEXITCODE) { throw 'Cannot resolve the ICMP transport dependency' }
$dependency = $dependencyJson | ConvertFrom-Json
if ($dependency.Version -cne 'v0.4.29' -or $dependency.Replace) {
  throw 'Review the OHOS ICMP adaptation for the selected sing-tun dependency'
}
$source = Join-Path $dependency.Dir 'ping/socket_unix.go'
$originalHash = (Get-FileHash -LiteralPath $source).Hash.ToLowerInvariant()
if ($originalHash -cne '93398dd76a773b7933fcc263fd4cf45af7e18ecc94f6d36b69fe737a716293f1') {
  throw 'Unexpected sing-tun ICMP socket source'
}
$target = Join-Path $Stage 'sing-tun-ohos'
Copy-Item -LiteralPath $dependency.Dir -Destination $target -Recurse
$targetSource = Join-Path $target 'ping/socket_unix.go'
$before = @'
	err = unix.Bind(fd, M.AddrPortToSockaddr(netip.AddrPortFrom(bindAddress, 0)))
	if err != nil {
		return nil, err
	}
'@
$after = @'
	// OHOS ordinary IPv4 ping sockets acquire their identifier on connect.
	if privileged || !destination.Is4() {
		err = unix.Bind(fd, M.AddrPortToSockaddr(netip.AddrPortFrom(bindAddress, 0)))
		if err != nil {
			return nil, err
		}
	}
'@
$text = [IO.File]::ReadAllText($source)
$before = $before.Replace("`r`n", "`n")
$after = $after.Replace("`r`n", "`n")
if (!$text.Contains($before)) { throw 'Cannot locate the upstream ICMP bind operation' }
(Get-Item -LiteralPath $targetSource).IsReadOnly = $false
[IO.File]::WriteAllText($targetSource, $text.Replace($before, $after))
& $Go -C $Stage mod edit "-replace=$moduleName@$($dependency.Version)=./sing-tun-ohos"
if ($LASTEXITCODE) { throw 'Cannot select the OHOS ICMP dependency' }
[ordered]@{
  module=$moduleName; version=$dependency.Version; upstreamSum=$dependency.Sum
  file='ping/socket_unix.go'; originalSha256=$originalHash
  adaptedSha256=(Get-FileHash -LiteralPath $targetSource).Hash.ToLowerInvariant()
}
