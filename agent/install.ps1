# Run in an elevated PowerShell, after enrollment. Use a dedicated install folder.
param([string]$ProjectRoot = (Split-Path $PSScriptRoot -Parent),
      [string]$Python = '', [switch]$ConfigureDns)
$ErrorActionPreference = 'Stop'
function Restore-DnsFromBackup([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    $Saved = @(Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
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
function Invoke-IcaclsChecked {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    $Output = @(& icacls.exe @Arguments 2>&1)
    $ExitCode = $LASTEXITCODE
    $Text = ($Output | Out-String).Trim()
    if ($Text) { Write-Host $Text }
    if ($ExitCode -ne 0 -or $Text -match 'Failed processing\s+[1-9]\d*\s+files?') {
        throw $FailureMessage
    }
}
$admin = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator with parent consent.' }
$ProjectRoot = (Resolve-Path $ProjectRoot).Path
if (-not (Test-Path "$ProjectRoot\agent\service.py")) { throw 'Use the dedicated MultiKid project folder.' }
if ([string]::IsNullOrWhiteSpace($Python)) { $Python = "$ProjectRoot\.venv\Scripts\python.exe" }
if (-not (Test-Path $Python)) { throw 'Create .venv and install agent requirements first.' }
$Scripts = Split-Path -Parent $Python
$Venv = Split-Path -Parent $Scripts
$Pywin32 = Join-Path $Venv 'Lib\site-packages'
$Pywin32System = Join-Path $Pywin32 'pywin32_system32'
$PythonVersion = (& $Python -c "import sys; print(str(sys.version_info.major) + str(sys.version_info.minor))").Trim()
if ($LASTEXITCODE -ne 0 -or $PythonVersion -notmatch '^3[0-9]{2}$') { throw 'Cannot determine the venv Python DLL version.' }
$PythonBase = (& $Python -c "import sys; print(sys.base_prefix)").Trim()
if ($LASTEXITCODE -ne 0) { throw 'Cannot determine the base Python installation directory.' }
if ($PythonBase -match '^[A-Za-z]:\\Users\\[^\\]+\\') {
    throw "Python is installed inside a user profile ($PythonBase). The LocalSystem service and child Windows account cannot rely on another user's private AppData. Install Python for all users under Program Files, recreate .venv, reinstall requirements-dev.txt, then run this installer again."
}
# Fail before changing DNS, ACLs, tasks or the installed service when the venv
# cannot load the native modules the LocalSystem service imports at startup.
$ServicePreflight = @(& $Python -c "from cryptography.hazmat.primitives.ciphers.aead import AESGCM; import win32service, win32serviceutil, servicemanager; from agent.main import serve" 2>&1)
if ($LASTEXITCODE -ne 0) {
    $PreflightDetails = ($ServicePreflight | Out-String).Trim()
    throw "The service Python environment failed its startup preflight. Recreate .venv with the all-users Python installation and reinstall requirements-dev.txt before installing the service.`n$PreflightDetails"
}
$ExistingService = Get-Service -Name MultiKidAgent -ErrorAction SilentlyContinue
if ($ExistingService) {
    Stop-Service MultiKidAgent -Force -ErrorAction SilentlyContinue
    try { $ExistingService.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {}
}
$HostCandidates = @(
    (Join-Path $Pywin32 'win32\pythonservice.exe'),
    (Join-Path $Venv 'pythonservice.exe'),
    (Join-Path $Scripts 'pythonservice.exe')
)
$HostSource = $HostCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $HostSource) { throw 'pywin32 pythonservice.exe was not found in the venv.' }
$HostDestination = Join-Path $Scripts 'pythonservice.exe'
if ($HostSource -ne $HostDestination) { Copy-Item $HostSource $HostDestination -Force }
foreach ($DllName in @("python$PythonVersion.dll", "python3.dll", "pywintypes$PythonVersion.dll")) {
    # Prefer the DLLs belonging to this exact interpreter; pywintypes is
    # normally shipped in pywin32_system32 instead of the Python base folder.
    $DllSource = Join-Path $PythonBase $DllName
    if (-not (Test-Path $DllSource)) { $DllSource = Join-Path $Pywin32System $DllName }
    if (-not (Test-Path $DllSource)) { throw "Required pywin32 service DLL not found: $DllName" }
    Copy-Item $DllSource (Join-Path $Scripts $DllName) -Force
}
# Some Python installers keep the MSVC runtime beside python.exe. The service
# host loads native wheels from a different directory, so stage these app-local
# dependencies when the base install provides them.
foreach ($DllName in @('vcruntime140.dll', 'vcruntime140_1.dll')) {
    $DllSource = Join-Path $PythonBase $DllName
    if (Test-Path $DllSource) { Copy-Item $DllSource (Join-Path $Scripts $DllName) -Force }
}
$State = "$env:ProgramData\MultiKid"
if (-not (Test-Path "$State\config.json")) { throw 'Enroll first: python -m agent.main enroll --server ... --pin ... --ca ... --code ...' }
if (-not (Test-Path "$State\ipc-token.txt")) {
    $IpcToken = (& $Python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
    if ($LASTEXITCODE -ne 0 -or -not $IpcToken) { throw 'Cannot generate local IPC token.' }
    Set-Content -LiteralPath "$State\ipc-token.txt" -Value $IpcToken -Encoding ASCII
}
# Restrict the state directory itself. SYSTEM and Administrators pass full
# access to children; Users get traverse on the directory and read on only the
# IPC token. Never apply (OI)/(CI) recursively to files: these flags describe
# directory inheritance and must be set on the parent directory only.
Invoke-IcaclsChecked -Arguments @(
    $State, '/inheritance:r', '/grant:r',
    '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(X)', '/Q'
) -FailureMessage 'Cannot protect the state directory ACL.'
Invoke-IcaclsChecked -Arguments @(
    "$State\*", '/reset', '/T', '/C', '/Q'
) -FailureMessage 'Cannot reset state-file ACLs to inherit from the protected state directory.'
Invoke-IcaclsChecked -Arguments @(
    "$State\ipc-token.txt", '/inheritance:r', '/grant:r',
    '*S-1-5-18:F', '*S-1-5-32-544:F', '*S-1-5-32-545:R', '/Q'
) -FailureMessage 'Cannot protect the IPC token ACL.'
Push-Location $ProjectRoot
try {
    if ($ExistingService) {
        & $Python -m agent.service remove | Out-Null
    }
    & $Python -m agent.service --startup auto install
    if ($LASTEXITCODE -ne 0) { throw 'Service installation failed.' }
    # Set ACLs on the project root only. Child folders and files inherit them.
    # Reset existing descendants after the root ACL is in place so a retry also
    # repairs files left with disabled/empty inheritance by an older installer.
    Invoke-IcaclsChecked -Arguments @(
        $ProjectRoot, '/inheritance:r', '/grant:r',
        '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX', '/Q'
    ) -FailureMessage 'Cannot protect the project root ACL.'
    Invoke-IcaclsChecked -Arguments @(
        "$ProjectRoot\*", '/reset', '/T', '/C', '/Q'
    ) -FailureMessage 'Cannot reset project-file ACLs to inherit from the protected project folder.'
    & sc.exe failure MultiKidAgent reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
    $PythonW = Join-Path (Split-Path $Python -Parent) 'pythonw.exe'
    $UiExec = if (Test-Path $PythonW) { $PythonW } else { $Python }
    $Action = New-ScheduledTaskAction -Execute $UiExec -Argument '-m agent.main ui' -WorkingDirectory $ProjectRoot
    # Interactive logon task, visible UI + tray icon for each ordinary user; no SYSTEM tray UI.
    $Trigger = New-ScheduledTaskTrigger -AtLogOn
    $Principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    $Settings = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName 'MultiKid Visible Companion' -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    if ($ConfigureDns) {
        # Save the original interface IPv4 & IPv6 DNS before changing it; restore on uninstall.
        $UpIndexes = @(Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -ExpandProperty ifIndex)
        $Dns = @(Get-DnsClientServerAddress | Where-Object { $UpIndexes -contains $_.InterfaceIndex })
        $DnsBackup = "$State\dns-original.json"
        # Preserve the first recorded adapter settings on repeated installs.
        # Replacing this file after DNS is already loopback would lose the real
        # resolver configuration needed for recovery.
        if (-not (Test-Path $DnsBackup)) {
            @($Dns | Select-Object InterfaceIndex,AddressFamily,ServerAddresses) | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $DnsBackup -Encoding UTF8
        }
        try {
            $Dns | ForEach-Object {
                if ($_.AddressFamily -eq 23) {
                    Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ServerAddresses @('::1')
                } else {
                    Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ServerAddresses @('127.0.0.1')
                }
            }
            Clear-DnsClientCache
        } catch {
            $DnsFailure = $_
            try {
                Restore-DnsFromBackup $DnsBackup
            } catch {
                throw "DNS setup failed ($($DnsFailure.Exception.Message)); automatic restoration also failed ($($_.Exception.Message)). Original settings remain saved at $DnsBackup."
            }
            throw $DnsFailure
        }
    }
    try {
        Start-Service MultiKidAgent -ErrorAction Stop
    } catch {
        $StartFailure = $_
        if ($ConfigureDns) { Restore-DnsFromBackup "$State\dns-original.json" }
        $StartedAt = (Get-Date).AddMinutes(-2)
        $ServiceEvents = @(
            foreach ($LogName in @('System', 'Application')) {
                Get-WinEvent -FilterHashtable @{ LogName = $LogName; StartTime = $StartedAt } -MaxEvents 40 -ErrorAction SilentlyContinue |
                    Where-Object { $_.Message -match 'MultiKidAgent|MultiKid Visible Family Companion|pythonservice|Python Service' } |
                    Select-Object -First 4 TimeCreated, Id, ProviderName, Message
            }
        )
        if ($ServiceEvents.Count -gt 0) {
            $EventDetails = ($ServiceEvents | Format-List | Out-String).Trim()
            throw "The service did not start: $($StartFailure.Exception.Message)`nRecent service events:`n$EventDetails"
        }
        throw $StartFailure
    }
    Write-Host 'Installed. Run the visible companion in the child session. Without it, monitoring/enforcement stops.'
} finally { Pop-Location }
