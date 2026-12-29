"""Publish a fresh evidence directory relative to its opened parent."""

import ctypes
import os

from .evidence_archive import VerificationError


def valid_basename(name):
    return name not in ("", ".", "..") and "/" not in name and "\0" not in name


def rename_noreplace(parent, source, destination):
    # The other packaging CLIs use renameat2 with AT_FDCWD. Both names here
    # must resolve relative to the parent opened before verification.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise VerificationError("atomic promotion requires Linux renameat2") from error
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    source, destination = os.fsencode(source), os.fsencode(destination)
    if rename(parent, source, parent, destination, 1):  # RENAME_NOREPLACE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
