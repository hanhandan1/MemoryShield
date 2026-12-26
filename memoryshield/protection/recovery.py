"""One-file approval, masked diff and rollback. Never restore native memory."""
import os
import secrets
from hashlib import sha256
from memoryshield.store import Denied, require
from .discovery import read, safe


def masked_diff(old, new):
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    count = max(len(a), len(b))
    indices = [i+1 for i in range(count) if i >= min(len(a),len(b)) or a[i] != b[i]]
    return dict(before=len(a), after=len(b), changed=len(indices), lines=indices[:30])


def install(path, old, new):
    """Only replace an existing, single-link file. Preserve the old image until readback."""
    from ops.vault import exclusive
    temp = path.with_name(".ms3-" + secrets.token_hex(16))
    rollback = path.with_name(".ms3-" + secrets.token_hex(16))
    preserve = False
    try:
        safe(path)
        exclusive(temp, new)
        exclusive(rollback, old)
        require(read(temp)[0] == new and read(rollback)[0] == old, "STAGING")
        require(read(path)[0] == old, "STALE")
        os.replace(temp, path)
        try:
            require(read(path)[0] == new, "READBACK")
        except (OSError, ValueError):
            preserve = True
            try:
                safe(path)
                os.replace(rollback, path)
                require(read(path)[0] == old, "ROLLBACK_FAILED")
                preserve = False
            except (OSError, ValueError):
                raise Denied("ROLLBACK_FAILED") from None
            raise Denied("ROLLED_BACK") from None
    finally:
        temp.unlink(missing_ok=True)
        if not preserve:
            rollback.unlink(missing_ok=True)


def checked(asset):
    raw, _ = read(asset.path)
    require(sha256(raw).hexdigest() == asset.row["sha256"], "STALE")
    return raw
