"""Offline acceptance of the supplied classification and safe DNS test corpus."""
import csv
from pathlib import Path

from agent.dns_proxy import DNSProxy

ROOT = Path(__file__).resolve().parent.parent


def rows(name):
    with (ROOT / 'data' / name).open(encoding='utf-8-sig') as source:
        return list(csv.DictReader(source))


def test_classification_has_two_hundred_unique_entries_and_six_categories():
    entries = rows('categories.csv')
    assert len(entries) >= 200
    assert len({item['domain'] for item in entries}) == len(entries)
    assert {item['category'] for item in entries} == {'educational', 'entertainment', 'social', 'games', 'age_restricted', 'unclassified'}
    assert all(item['domain'].endswith('.example') for item in entries if item['category'] == 'age_restricted')


def test_dns_policy_blocks_all_fifty_safe_fixtures_and_subdomains():
    proxy = DNSProxy()
    blocked = rows('dns_blocked50.csv')
    assert len(blocked) == 50
    assert all(proxy.decision(item['domain']) == 'block' for item in blocked)
    assert all(proxy.decision('child.' + item['domain']) == 'block' for item in blocked)


def test_dns_policy_no_false_positives_on_twenty_education_controls():
    proxy = DNSProxy()
    education = rows('dns_education20.csv')
    assert len(education) == 20
    assert all(proxy.decision(item['domain']) == 'allow' for item in education)
