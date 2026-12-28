"""Restore administrator-recorded adapter DNS when the visible companion stops.

No forwarding/filtering remains active without the user window. This prevents a
closed window from leaving the child's entire network unusable.
"""
import os
from pathlib import Path
import subprocess


class DNSAdapter:
    def __init__(self, state_directory):
        self.backup = Path(state_directory) / 'dns-original.json'
        self.active = False

    def _run(self, script):
        # The path is supplied as an environment value, never interpolated into code.
        environment = os.environ.copy()
        environment['MULTIKID_DNS_BACKUP'] = str(self.backup)
        subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                       check=True, timeout=30, capture_output=True, env=environment)

    def enable(self):
        if os.name != 'nt' or not self.backup.exists():
            return False
        self._run("$ErrorActionPreference='Stop'; "
                  "$Saved=@(Get-Content -LiteralPath $env:MULTIKID_DNS_BACKUP -Raw | ConvertFrom-Json); "
                  "$Errors=@(); "
                  "$Saved | ForEach-Object { $Row=$_; $Families=@($Row.AddressFamily); "
                  "$Family=if ($Families.Count -gt 0) { [int]$Families[0] } else { 2 }; "
                  "foreach ($IndexValue in @($Row.InterfaceIndex)) { if ($null -ne $IndexValue) { try { "
                  "if ($Family -eq 23) { Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ServerAddresses @('::1') } "
                  "else { Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ServerAddresses @('127.0.0.1') } "
                  "} catch { $Errors += $_.Exception.Message } } } }; "
                  "Clear-DnsClientCache; if ($Errors.Count -gt 0) { throw ($Errors -join '; ') }")
        self.active = True
        return True

    def restore(self):
        if os.name != 'nt' or not self.backup.exists():
            return
        self._run("$ErrorActionPreference='Stop'; "
                  "$Saved=@(Get-Content -LiteralPath $env:MULTIKID_DNS_BACKUP -Raw | ConvertFrom-Json); "
                  "$Errors=@(); "
                  "$Saved | ForEach-Object { $Row=$_; $Addresses=@($Row.ServerAddresses | Where-Object { $_ }); "
                  "if ($Addresses.Count -eq 0) { foreach ($IndexValue in @($Row.InterfaceIndex)) { if ($null -ne $IndexValue) { try { "
                  "Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ResetServerAddresses "
                  "} catch { $Errors += $_.Exception.Message } } } } }; "
                  "$Saved | ForEach-Object { $Row=$_; $Families=@($Row.AddressFamily); "
                  "if ($Families.Count -gt 0) { $Family=[int]$Families[0]; $Addresses=@($Row.ServerAddresses | Where-Object { $_ }); "
                  "if ($Family -eq 23) { $Addresses=@($Addresses | Where-Object { $_ -match ':' }) } "
                  "else { $Addresses=@($Addresses | Where-Object { $_ -notmatch ':' }) }; "
                  "if ($Addresses.Count -gt 0) { foreach ($IndexValue in @($Row.InterfaceIndex)) { if ($null -ne $IndexValue) { try { "
                  "Set-DnsClientServerAddress -InterfaceIndex ([int]$IndexValue) -ServerAddresses $Addresses "
                  "} catch { $Errors += $_.Exception.Message } } } } } }; "
                  "Clear-DnsClientCache; if ($Errors.Count -gt 0) { throw ($Errors -join '; ') }")
        self.active = False
