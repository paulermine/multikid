# Legitimate removal: parent logs in on this machine; server revokes this device and audits removal.
param([string]$ProjectRoot = (Split-Path $PSScriptRoot -Parent))
$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator. Parent login is also required.' }
$ProjectRoot = (Resolve-Path $ProjectRoot).Path
$Python = "$ProjectRoot\.venv\Scripts\python.exe"
Push-Location $ProjectRoot
try {
    & $Python -m agent.uninstall
    if ($LASTEXITCODE -ne 0) { throw 'Parent authentication or server revocation failed. No local changes made.' }
    $Service = Get-Service -Name MultiKidAgent -ErrorAction SilentlyContinue
    if ($Service) {
        Stop-Service MultiKidAgent -Force -ErrorAction SilentlyContinue
        try { $Service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {}
        & $Python -m agent.service remove
        if ($LASTEXITCODE -ne 0) { throw 'Service removal failed.' }
    }
    Unregister-ScheduledTask -TaskName 'MultiKid Visible Companion' -Confirm:$false -ErrorAction SilentlyContinue
    $Backup = "$env:ProgramData\MultiKid\dns-original.json"
    if (Test-Path $Backup) {
        $Saved = @(Get-Content $Backup -Raw | ConvertFrom-Json)
        foreach ($Row in $Saved) {
            $Addresses = @($Row.ServerAddresses | Where-Object { $_ })
            if ($Addresses.Count -eq 0) {
                foreach ($IndexValue in @($Row.InterfaceIndex)) {
                    Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ResetServerAddresses
                }
            }
        }
        foreach ($Row in $Saved) {
            $Families = @($Row.AddressFamily)
            if ($Families.Count -eq 0) { continue }
            $Family = [int]$Families[0]
            $Addresses = @($Row.ServerAddresses | Where-Object { $_ })
            if ($Family -eq 23) { $Addresses = @($Addresses | Where-Object { $_ -match ':' }) }
            else { $Addresses = @($Addresses | Where-Object { $_ -notmatch ':' }) }
            if ($Addresses.Count -gt 0) {
                foreach ($IndexValue in @($Row.InterfaceIndex)) {
                    Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ServerAddresses $Addresses
                }
            }
        }
        Clear-DnsClientCache
    }
    Remove-Item "$env:ProgramData\MultiKid" -Recurse -Force
    Write-Host 'Device revoked, service removed, original DNS restored and local cache deleted.'
} finally { Pop-Location }
