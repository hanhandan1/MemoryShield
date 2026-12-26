"""Encrypted, scope-bound audit state and versioned backups. Windows user key via V2."""
import json
import time
import secrets
from pathlib import Path
from hashlib import sha256

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from memoryshield.keyfile import HEADER, create_key, load_key
from memoryshield.store import Denied, encode, require
from ops.vault import exclusive, replace_receipt
from .discovery import read, safe, MAX_SIZE

MAX_CATALOG = 64 << 20


class Archive:
    def __init__(self, directory, scope):
        self.root = Path(directory).absolute()
        safe(self.root, missing=True)
        self.root.mkdir(parents=True, exist_ok=True)
        safe(self.root)
        self.path = self.root/"catalog.bin"
        self.key = self.root/"operator.dpapi.key"
        new = safe(self.key, missing=True) is None
        if new:
            require(not any(p.name != "catalog.lock" for p in self.root.iterdir()), "MISSING_KEY")
            create_key(self.key)
        else:
            require(safe(self.path, missing=True) is not None, "CATALOG_MISSING")
        self.key_stamp = self._key_stamp()
        self.cipher = AESGCM(load_key(self.key))
        self._check_key()
        self.scope = scope
        self.stamp = None
        if new:
            # Create the first catalog alongside the key, even for an empty hook
            # import. An existing key must never authorize an implicit reset.
            self.save(dict(previous=None, versions={}, reviews={}, revoked=[], log=[], history=[]))

    def _key_stamp(self):
        try:
            raw, _ = read(self.key, limit=16384+len(HEADER))
        except FileNotFoundError:
            raise Denied("MISSING_KEY") from None
        return sha256(raw).digest()

    def _check_key(self):
        require(self._key_stamp() == self.key_stamp, "KEY_CHANGED")

    def seal(self, data, name):
        nonce = secrets.token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, data, (self.scope + "/" + name).encode())

    def open(self, path, limit):
        raw, _ = read(path, limit=limit+28)
        require(len(raw) >= 28, "DAMAGED")
        try:
            return self.cipher.decrypt(raw[:12], raw[12:], (self.scope + "/" + path.name).encode())
        except InvalidTag:
            raise Denied("DAMAGED") from None

    def load(self):
        self._check_key()
        require(safe(self.path, missing=True) is not None, "CATALOG_MISSING")
        data = self.open(self.path, MAX_CATALOG)
        self.stamp = sha256(data).digest()
        return json.loads(data)

    def save(self, state):
        raw = encode(state).encode()
        require(len(raw) <= MAX_CATALOG, "ARCHIVE_LIMIT")
        blob = self.seal(raw, self.path.name)
        if self.stamp is None:
            self._check_key()
            exclusive(self.path, blob)
        else:
            # A transient Windows sharing conflict may block the final rename.
            # Revalidate the old receipt before every attempt, never bypass ACLs.
            for delay in (0.03, 0.10, 0.25, None):
                require(sha256(self.open(self.path, MAX_CATALOG)).digest() == self.stamp, "STALE_CATALOG")
                self._check_key()
                try:
                    replace_receipt(self.path, blob)
                    break
                except PermissionError as exc:
                    if delay is None or getattr(exc, "winerror", None) not in (5, 32):
                        raise
                    time.sleep(delay)
        self.stamp = sha256(raw).digest()

    def backup(self, raw):
        self._check_key()
        require(len(raw) <= MAX_SIZE, "OVERSIZE")
        name = secrets.token_hex(20) + ".ms3"
        exclusive(self.root/name, self.seal(raw, name))
        require(self.open(self.root/name, MAX_SIZE) == raw, "READBACK")
        return name

    def restore_bytes(self, version):
        self._check_key()
        name = version["blob"]
        require(name and Path(name).name == name and name.endswith(".ms3"), "NO_BACKUP")
        raw = self.open(self.root/name, MAX_SIZE)
        require(sha256(raw).hexdigest() == version["sha256"], "DAMAGED")
        return raw
