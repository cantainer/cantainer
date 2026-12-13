#!/usr/bin/env python3
"""SPIKE (13.3a, candidate B): rewrite a 64-bit little-endian ELF's PT_INTERP in place.

    patch_interp.py FILE [NEW]   (NEW defaults to /proc/self/fd/9)

NEW must fit in the existing PT_INTERP segment; the rest is NUL-padded. Prints old -> new.
"""
import struct
import sys

path = sys.argv[1]
new = (sys.argv[2] if len(sys.argv) > 2 else "/proc/self/fd/9").encode()
with open(path, "r+b") as f:
    data = bytearray(f.read())
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE"
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, = struct.unpack_from("<I", data, off)
        if p_type == 3:  # PT_INTERP
            p_offset, = struct.unpack_from("<Q", data, off + 8)
            p_filesz, = struct.unpack_from("<Q", data, off + 32)
            old = bytes(data[p_offset:p_offset + p_filesz]).rstrip(b"\0")
            assert len(new) + 1 <= p_filesz, f"{new!r} doesn't fit in {p_filesz} bytes"
            data[p_offset:p_offset + p_filesz] = new + b"\0" * (p_filesz - len(new))
            f.seek(0)
            f.write(data)
            print(f"{path}: {old.decode()} -> {new.decode()}")
            break
    else:
        sys.exit(f"{path}: no PT_INTERP")
