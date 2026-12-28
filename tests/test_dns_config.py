"""The enrollment config keeps an explicitly selected upstream across service starts."""
import json

from agent.main import load_dns_upstream, load_dns_upstream_port


def test_load_configured_dns_upstream_address_and_port(tmp_path):
    (tmp_path / 'config.json').write_text(json.dumps({
        'server_url': 'https://family.example',
        'dns_upstream': '2001:4860:4860::8888',
        'dns_upstream_port': 5353,
    }), encoding='utf-8')
    assert load_dns_upstream(tmp_path) == '2001:4860:4860::8888'
    assert load_dns_upstream_port(tmp_path) == 5353


def test_old_enrollment_config_uses_standard_dns_port(tmp_path):
    (tmp_path / 'config.json').write_text(json.dumps({'server_url': 'https://family.example'}), encoding='utf-8')
    assert load_dns_upstream(tmp_path) is None
    assert load_dns_upstream_port(tmp_path) == 53
