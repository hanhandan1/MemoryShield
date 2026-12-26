"""Windows user-scoped key files. Plain 32-byte lab keys remain supported."""
import ctypes as ct
import os
from pathlib import Path
import secrets

from .store import require

HEADER = b"MSHIELD-USER-DPAPI-v1\0"


class Blob(ct.Structure):
    _fields_ = [("size",ct.c_uint32), ("ptr",ct.c_void_p)]


def _dpapi(raw, *, protect):
    require(os.name=="nt", "DPAPI_WINDOWS_ONLY")
    buf = ct.create_string_buffer(raw)
    source = Blob(len(raw),ct.addressof(buf))
    output = Blob()
    api = ct.WinDLL("crypt32", use_last_error=True)
    fn = api.CryptProtectData if protect else api.CryptUnprotectData
    fn.argtypes = [ct.POINTER(Blob),ct.c_void_p,ct.c_void_p,ct.c_void_p,
                   ct.c_void_p,ct.c_uint32,ct.POINTER(Blob)]
    fn.restype = ct.c_int
    free = ct.WinDLL("kernel32").LocalFree
    free.argtypes, free.restype = [ct.c_void_p], ct.c_void_p
    try:
        # CRYPTPROTECT_UI_FORBIDDEN only. Do not allow machine-wide unprotection.
        require(fn(ct.byref(source),None,None,None,None,1,ct.byref(output)), "DPAPI_FAILED")
        require(output.ptr and 0 < output.size <= 16384, "DPAPI_SIZE")
        return ct.string_at(output.ptr,output.size)
    finally:
        ct.memset(ct.addressof(buf),0,ct.sizeof(buf))
        if output.ptr:
            ct.memset(output.ptr,0,output.size)
            free(output.ptr)


def protected_name(path):
    return Path(path).name.casefold().endswith(".dpapi.key")


def create_key(path):
    raw = secrets.token_bytes(32)
    if protected_name(path):
        raw = HEADER + _dpapi(raw,protect=True)
    flags = os.O_WRONLY | os.O_EXCL | os.O_CREAT | getattr(os,"O_BINARY",0)
    with os.fdopen(os.open(path,flags,0o600),"wb") as handle:
        handle.write(raw)


def load_key(path):
    path = Path(path)
    require(path.is_file() and path.stat().st_size <= 16384+len(HEADER), "KEY")
    raw = path.read_bytes()
    if protected_name(path) or raw.startswith(HEADER):
        require(raw.startswith(HEADER) and len(raw)>32, "DPAPI_FORMAT")
        raw = _dpapi(raw[len(HEADER):],protect=False)
    require(len(raw)==32,"KEY")
    return raw
