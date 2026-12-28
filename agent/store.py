"""Machine ACL protected SQLite cache; every payload encrypted with AES-256-GCM.

The Windows state key is DPAPI machine protected. Non-Windows execution is only
for tests and requires MULTIKID_AGENT_KEY (base64, 32 bytes).
"""
import base64
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def state_key(directory):
    supplied = os.getenv('MULTIKID_AGENT_KEY')
    if supplied:
        key = base64.b64decode(supplied, validate=True)
        if len(key) != 32:
            raise ValueError('MULTIKID_AGENT_KEY must encode 32 bytes')
        return key
    if os.name != 'nt':
        raise RuntimeError('Windows DPAPI required; tests may supply MULTIKID_AGENT_KEY')
    import win32crypt
    path = Path(directory) / 'state-key.dpapi'
    if path.exists():
        return win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, 0)[1]
    key = secrets.token_bytes(32)
    encrypted = win32crypt.CryptProtectData(key, 'MultiKid state', None, None, None, 4)
    path.write_bytes(encrypted)
    return key


class Store:
    def __init__(self, directory, key=None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.cipher = AESGCM(key or state_key(self.directory))
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.directory / 'cache.sqlite3', check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, created REAL NOT NULL, payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS commands (id TEXT PRIMARY KEY, applied REAL NOT NULL);
        ''')
        self.db.commit()

    def _encrypt(self, value):
        nonce = secrets.token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, json.dumps(value, ensure_ascii=False).encode(), b'multikid-cache-v1')

    def _decrypt(self, blob):
        return json.loads(self.cipher.decrypt(blob[:12], blob[12:], b'multikid-cache-v1'))

    def get(self, key, default=None):
        with self.lock:
            row = self.db.execute('SELECT value FROM state WHERE key=?', (key,)).fetchone()
            return self._decrypt(row[0]) if row else default

    def set(self, key, value):
        with self.lock, self.db:
            self.db.execute('INSERT OR REPLACE INTO state VALUES (?,?)', (key, self._encrypt(value)))

    def add_event(self, event):
        with self.lock, self.db:
            self.db.execute('INSERT INTO outbox(created,payload) VALUES (?,?)', (time.time(), self._encrypt(event)))

    def batch(self, limit=100):
        with self.lock:
            existing = self.get('pending_batch')
            if existing:
                return existing
            rows = self.db.execute('SELECT id,payload FROM outbox ORDER BY id LIMIT ?', (limit,)).fetchall()
            if not rows:
                return None
            batch = {'batch_id': str(uuid.uuid4()), 'ids': [x[0] for x in rows],
                     'events': [self._decrypt(x[1]) for x in rows]}
            self.set('pending_batch', batch)
            return batch

    def accept_batch(self, batch_id):
        with self.lock, self.db:
            batch = self.get('pending_batch')
            if batch and batch['batch_id'] == batch_id:
                self.db.executemany('DELETE FROM outbox WHERE id=?', [(i,) for i in batch['ids']])
                self.db.execute('DELETE FROM state WHERE key=?', ('pending_batch',))

    def command_applied(self, command_id):
        with self.lock:
            return self.db.execute('SELECT 1 FROM commands WHERE id=?', (str(command_id),)).fetchone() is not None

    def mark_command(self, command_id):
        with self.lock, self.db:
            self.db.execute('INSERT OR IGNORE INTO commands VALUES (?,?)', (str(command_id), time.time()))

    def purge(self):
        """Forget historical activity and queue atomically; retain enrollment and signed policy."""
        with self.lock, self.db:
            self.db.execute('DELETE FROM outbox')
            self.db.execute("DELETE FROM state WHERE key NOT IN ('credentials','signed_policy','usage','pending_purge')")
        with self.lock:
            self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')

    def invalidate_enrollment(self):
        """Revoked/expired refresh credentials cannot retain hidden activity offline."""
        with self.lock, self.db:
            self.db.execute('DELETE FROM outbox')
            self.db.execute('DELETE FROM state')
            self.db.execute('DELETE FROM commands')
        with self.lock:
            self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')

    def retention(self, now=None):
        cutoff = (time.time() if now is None else now) - 90 * 86400
        with self.lock, self.db:
            self.db.execute('DELETE FROM outbox WHERE created < ?', (cutoff,))
            self.db.execute('DELETE FROM commands WHERE applied < ?', (cutoff,))
            batch = self.get('pending_batch')
            if batch:
                present = {r[0] for r in self.db.execute('SELECT id FROM outbox')}
                if any(i not in present for i in batch['ids']):
                    self.db.execute('DELETE FROM state WHERE key=?', ('pending_batch',))

    def close(self):
        with self.lock:
            self.db.close()
