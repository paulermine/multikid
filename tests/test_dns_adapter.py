"""DNS restoration script regressions that are safe to run outside Windows."""
from pathlib import Path
from types import SimpleNamespace

from agent.dns_adapter import DNSAdapter


def test_restore_replays_dns_addresses_per_family_after_any_dhcp_reset(tmp_path, monkeypatch):
    backup = tmp_path / 'dns-original.json'
    backup.write_text('[]', encoding='utf-8')
    adapter = DNSAdapter(tmp_path)
    captured = []
    adapter._run = captured.append
    monkeypatch.setattr('agent.dns_adapter.os', SimpleNamespace(name='nt'))

    adapter.restore()

    script = captured[0]
    assert 'AddressFamily' in script
    assert 'InterfaceIndex' in script
    assert 'ResetServerAddresses' in script
    assert '-ServerAddresses $Addresses' in script
    assert script.index('ResetServerAddresses') < script.index('-ServerAddresses $Addresses')
    assert 'Clear-DnsClientCache' in script
    assert '$Saved | Where-Object' not in script


def test_uninstall_powershell_also_restores_each_dns_family():
    source = (Path(__file__).resolve().parents[1] / 'agent' / 'uninstall.ps1').read_text(encoding='utf-8')
    assert 'AddressFamily' in source
    assert 'InterfaceIndex' in source
    assert 'ResetServerAddresses' in source
    assert '-ServerAddresses $Addresses' in source
    assert source.index('ResetServerAddresses') < source.index('-ServerAddresses $Addresses')


def test_install_powershell_stops_existing_service_and_restores_per_family():
    source = (Path(__file__).resolve().parents[1] / 'agent' / 'install.ps1').read_text(encoding='utf-8')
    assert 'AddressFamily' in source
    assert 'ResetServerAddresses' in source
    assert '-ServerAddresses $Addresses' in source
    assert source.index('ResetServerAddresses') < source.index('-ServerAddresses $Addresses')
    assert 'WaitForStatus' in source


def test_installer_recursively_restricts_existing_state_and_project_files():
    source = (Path(__file__).resolve().parents[1] / 'agent' / 'install.ps1').read_text(encoding='utf-8')
    state_acl = next(line for line in source.splitlines() if line.startswith('& icacls $State /inheritance:r'))
    token_acl = next(line for line in source.splitlines() if 'icacls "$State\\ipc-token.txt"' in line)
    project_acl = next(line for line in source.splitlines() if line.startswith('& icacls $ProjectRoot /inheritance:r'))
    assert '/T /C' in state_acl
    assert '*S-1-5-32-545:R' in token_acl
    assert '/T /C' in project_acl
