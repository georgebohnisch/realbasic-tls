#!/usr/bin/env python3
"""Wrap a fork-bearing Classic REALbasic plug-in in validated MacBinary III."""
import argparse
import binascii
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

NAME = "REALBasic TLS"
TYPE_CREATOR = b"RBPlRBv2"
MASK_CLASSIC_INIT = 0x0100
FINDER = "com.apple.FinderInfo"
RESOURCE = "com.apple.ResourceFork"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def run(*args):
    return subprocess.check_output(args)

def xattr(path, kind):
    return bytes.fromhex(run("/usr/bin/xattr", "-px", kind, str(path)).decode("ascii"))

def metadata(path):
    info, resource = xattr(path, FINDER), xattr(path, RESOURCE)
    need(len(info) == 32 and info[:8] == TYPE_CREATOR and bool(resource),
         "no expected Finder type/creator or resource fork")
    return path.read_bytes(), resource, info

def word(buf, pos):
    return struct.unpack_from(">H", buf, pos)[0]

def long(buf, pos):
    return struct.unpack_from(">I", buf, pos)[0]

def round128(n):
    return (n + 127) & ~127

def verify_blob(blob, data, resource, info):
    need(len(blob) >= 128, "short MacBinary")
    header = blob[:128]
    need(header[0] == 0 and 1 <= header[1] <= 31 and header[74] == header[82] == 0,
         "bad classic MacBinary header")
    need(header[2:2+header[1]].decode("mac_roman") == NAME, "unexpected filename")
    need(header[65:73] == info[:8], "type/creator lost during encode")
    need(bytes((header[73], header[101])) == info[8:10], "Finder flags lost during encode")
    need(header[102:106] == b"mBIN" and header[122:124] == b"\x82\x81",
         "not expected MacBinary III with v2-compatible version")
    need(word(header, 124) == binascii.crc_hqx(header[:124], 0), "header CRC mismatch")
    need(word(header, 99) == word(header, 120) == 0, "unsupported comment or secondary header")
    need(long(header, 83) == len(data) and long(header, 87) == len(resource),
         "declared fork size mismatch")
    data_start, rsrc_start = 128, 128 + round128(len(data))
    need(len(blob) == rsrc_start + round128(len(resource)), "truncated or trailing content")
    need(blob[data_start:data_start+len(data)] == data and blob[rsrc_start:rsrc_start+len(resource)] == resource,
         "stored fork byte mismatch")
    need(not any(blob[data_start+len(data):rsrc_start]) and not any(blob[rsrc_start+len(resource):]),
         "nonzero fork padding")

def fresh_destination(destination, suffix):
    need(destination.suffix.lower() == suffix, f"use a fresh {suffix} output path")
    need(not destination.exists() and not destination.is_symlink(), "output already exists")
    parent = destination.parent.resolve(strict=True)
    need(parent.is_dir(), "output parent must be an existing directory")
    return parent / destination.name

def package(source, destination):
    need(source.name == NAME and source.is_file() and not source.is_symlink(), "choose the exact fork-bearing file")
    source = source.resolve(strict=True)
    destination = fresh_destination(destination, ".bin")
    data, resource, info = metadata(source)
    with tempfile.TemporaryDirectory(prefix="macbinary-stage-", dir=destination.parent) as tmp:
        temp = Path(tmp)
        archive = temp / destination.name
        decode = temp / "decoded"
        decode.mkdir()
        run("/usr/bin/macbinary", "encode", "-t", "3", "-o", archive.name, "-C", tmp, str(source))
        blob=archive.read_bytes()
        verify_blob(blob, data, resource, info)
        run("/usr/bin/macbinary", "probe", str(archive))
        run("/usr/bin/macbinary", "decode", "-C", str(decode), str(archive))
        need(list(decode.iterdir()) == [decode / NAME], "unexpected decoded filenames")
        d, r, meta = metadata(decode / NAME)
        need(d == data and r == resource and meta[:8] == info[:8], "decoded data, resource or type/creator mismatch")
        need(((word(meta,8) ^ word(info,8)) & ~MASK_CLASSIC_INIT) == 0,
              "decoded non-init Finder flags changed; cannot approve this envelope")
        need((data, resource, info) == metadata(source), "source changed during packaging")
        # Finder desktop location/timestamps are not an interchange contract.
        # Retain no private data except the one verified archive at the requested path.
        os.link(archive, destination)
    print("MacBinary III host roundtrip verified")
    print("SHA256 data fork",hashlib.sha256(data).hexdigest())
    print("SHA256 resource fork",hashlib.sha256(resource).hexdigest())
    print("SHA256 wrapper",hashlib.sha256(blob).hexdigest())
    print("Finder type/creator",TYPE_CREATOR, "flags source/decoded", f"{word(info,8):04x}/{word(meta,8):04x}")

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("destination",type=Path)
    a=p.parse_args()
    try:
        package(a.source,a.destination)
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        p.exit(1,f"MacBinary preparation stopped: {e}\n")
