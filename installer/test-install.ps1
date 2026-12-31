# Installs a built MSI on this (throwaway CI) machine and checks that a tunnel really starts:
# wireguard.dll is installed next to cfbtelvpn.exe, is signed, and the tunnel service loads it from that file
# (not from memory). With -OldMsi it first installs that older version with a tunnel running, then upgrades,
# to check that an update over a connected PC works.
# Used by check.yml and release.yml. Needs an elevated PowerShell. Don't run it on a real PC.
param(
	[Parameter(Mandatory = $true)][string]$Msi,
	[string]$OldMsi
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramFiles 'CFBTEL VPN'
$tunnel = 'cfbtest'
$service = "CFBTELVPNTunnel`$$tunnel"

function Install-Msi([string]$path, [string]$what) {
	$log = Join-Path $env:RUNNER_TEMP "install-$what.log"
	Write-Host "[+] Installing $what ($path)"
	$p = Start-Process msiexec.exe -ArgumentList "/i `"$path`" /qn /norestart /l*v `"$log`"" -Wait -PassThru
	if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
		Get-Content $log -Tail 80
		throw "msiexec ($what) failed with exit code $($p.ExitCode)"
	}
	if ($p.ExitCode -eq 3010) { Write-Host "::warning::Installing $what asked for a restart (3010): a file was in use." }
}

function Wait-Tunnel([string]$when, [bool]$checkDll = $true) {
	for ($i = 0; $i -lt 60; $i++) {
		$s = Get-Service -Name $service -ErrorAction SilentlyContinue
		if ($s -and $s.Status -eq 'Running') { break }
		Start-Sleep -Seconds 1
	}
	$s = Get-Service -Name $service -ErrorAction SilentlyContinue
	if (-not $s -or $s.Status -ne 'Running') { throw "Tunnel service isn't running $when (state: $($s.Status))" }
	$adapter = $null
	for ($i = 0; $i -lt 30 -and -not $adapter; $i++) {
		$adapter = Get-NetAdapter -Name $tunnel -ErrorAction SilentlyContinue
		if (-not $adapter) { Start-Sleep -Seconds 1 }
	}
	if (-not $adapter) { throw "No '$tunnel' network adapter $when" }
	Write-Host "OK tunnel running $when; adapter: $($adapter.InterfaceDescription), $($adapter.Status)"
	if (-not $checkDll) { return }
	$svcPid = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
	$mods = (tasklist /m wireguard.dll /fi "PID eq $svcPid" | Out-String)
	if ($mods -notmatch 'wireguard\.dll') { throw "The tunnel service (PID $svcPid) didn't load wireguard.dll from a file $when" }
	$loaded = (Get-Process -Id $svcPid).Modules | Where-Object { $_.ModuleName -eq 'wireguard.dll' } | Select-Object -ExpandProperty FileName
	if ($loaded) {
		Write-Host "OK wireguard.dll loaded from: $loaded"
		if ($loaded -ne (Join-Path $dir 'wireguard.dll')) { throw "wireguard.dll loaded from the wrong place: $loaded" }
	} else {
		Write-Host "OK tasklist shows wireguard.dll loaded by PID $svcPid"
	}
}

function Start-TestTunnel {
	$wg = Join-Path $dir 'wg.exe'
	$key = (& $wg genkey).Trim()
	$peer = ((& $wg genkey) | & $wg pubkey).Trim()
	$conf = Join-Path $env:RUNNER_TEMP "$tunnel.conf"
	"[Interface]`r`nPrivateKey = $key`r`nAddress = 10.255.255.2/32`r`n`r`n[Peer]`r`nPublicKey = $peer`r`nAllowedIPs = 10.255.255.1/32`r`nEndpoint = 127.0.0.1:51820`r`n" | Set-Content -Encoding ascii $conf
	$out = Join-Path $env:RUNNER_TEMP 'installtunnel.txt'
	$p = Start-Process (Join-Path $dir 'cfbtelvpn.exe') -ArgumentList "/installtunnelservice `"$conf`"" -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError "$out.err"
	if (-not $p.WaitForExit(90000)) { $p.Kill(); throw "/installtunnelservice didn't finish in 90 seconds" }
	Get-Content $out, "$out.err" -ErrorAction SilentlyContinue
	if ($p.ExitCode -ne 0) { throw "/installtunnelservice failed with exit code $($p.ExitCode)" }
}

if ($OldMsi) {
	Install-Msi $OldMsi 'old version'
	Start-TestTunnel
	Wait-Tunnel 'on the old version' $false # the old version loads wireguard.dll from memory
}

Install-Msi $Msi 'new version'
Get-ChildItem $dir | Format-Table Name, Length -AutoSize | Out-String | Write-Host
$dll = Join-Path $dir 'wireguard.dll'
if (-not (Test-Path $dll)) { throw "wireguard.dll wasn't installed in $dir" }
$sig = Get-AuthenticodeSignature $dll
Write-Host "wireguard.dll signature: $($sig.Status), $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid') { throw "wireguard.dll's signature isn't valid" }
$exe = [IO.File]::ReadAllBytes((Join-Path $dir 'cfbtelvpn.exe'))
if ([Text.Encoding]::ASCII.GetString($exe).Contains('Projects\wireguard-nt')) { throw "cfbtelvpn.exe still contains wireguard.dll" }

if ($OldMsi) {
	Wait-Tunnel 'after the update'
} else {
	Start-TestTunnel
	Wait-Tunnel 'on a new install'
}

$p = Start-Process (Join-Path $dir 'cfbtelvpn.exe') -ArgumentList "/uninstalltunnelservice $tunnel" -PassThru -NoNewWindow -Wait
Write-Host "[+] Test tunnel removed (exit $($p.ExitCode))"
