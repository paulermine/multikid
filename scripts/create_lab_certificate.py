#!/usr/bin/env python3
"""Create a short-lived private lab CA and server TLS certificate without overwriting keys."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _restrict_windows_directory(path):
    """Keep lab private keys away from other local accounts on Windows."""
    if sys.platform != 'win32':
        return
    identity = subprocess.run(['whoami.exe'], check=True, capture_output=True, text=True).stdout.strip()
    if not identity:
        raise RuntimeError('Cannot determine the account that owns the lab certificates')
    subprocess.run([
        'icacls.exe', str(path), '/inheritance:r', '/grant:r',
        f'{identity}:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/T', '/C',
    ], check=True, capture_output=True, text=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', action='append', required=True, help='DNS hostname or IP; repeat for additional SANs')
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--days', type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.days <= 90:
        parser.error('Lab certificate lifetime must be 1–90 days')
    names = []
    for host in args.host:
        if not host or any(c in host for c in '/\\\n\r\t @'):
            parser.error('Host must be a DNS hostname or IP without scheme or port')
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            try:
                dns = host.encode('idna').decode('ascii')
                if ':' in dns or len(dns) > 253 or any(not label or len(label) > 63 for label in dns.rstrip('.').split('.')):
                    raise ValueError('Invalid hostname')
                names.append(x509.DNSName(dns))
            except (UnicodeError, ValueError):
                parser.error('Invalid DNS hostname')
    args.out.mkdir(parents=True, exist_ok=True)
    paths = {name: args.out / name for name in ['ca.key', 'ca.crt', 'server.key', 'server.crt']}
    if any(path.exists() for path in paths.values()):
        parser.error('Output contains existing key/certificate files; choose a new directory')
    _restrict_windows_directory(args.out)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'MultiKid private lab CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=args.days+1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    server = (x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.host[0])]))
              .issuer_name(ca_name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=args.days))
              .add_extension(x509.SubjectAlternativeName(names), critical=False)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
              .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(ca_key, hashes.SHA256()))
    payloads = {
        'ca.key': ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        'server.key': server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        'ca.crt': ca.public_bytes(serialization.Encoding.PEM),
        'server.crt': server.public_bytes(serialization.Encoding.PEM),
    }
    for name, payload in payloads.items():
        # Exclusive create protects against a file appearing after the initial check.
        with paths[name].open('xb') as stream:
            stream.write(payload)
        if name.endswith('.key'):
            paths[name].chmod(0o600)
    print('Lab CA certificate:', paths['ca.crt'].resolve())
    print('Server certificate:', paths['server.crt'].resolve())
    print('SHA256 certificate pin:', hashlib.sha256(server.public_bytes(serialization.Encoding.DER)).hexdigest())
    print('Keep both private keys private. Trust only ca.crt on lab clients after verifying it out of band.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
