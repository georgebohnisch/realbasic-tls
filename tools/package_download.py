#!/usr/bin/env python3
"""Package one reviewed Classic plug-in and its matching notices and trust source."""
import argparse
import hashlib
import io
import json
import subprocess
import os
import re
from pathlib import Path
import stat
import tempfile
import zipfile

from package_macbinary import fresh_destination, metadata, need, package, verify_blob

PAYLOAD_NAME = "REALBasic-TLS.bin"
READ_ME_NAME = "Read Me.txt"
LICENSE_NAME = "LICENSE.txt"
NOTICE_NAME = "Third-Party Notices.txt"
TRUST_NAME = "Corresponding Trust Source.zip"
MANIFEST_NAME = "SOURCE-MANIFEST.json"
MANIFEST_SHA = "07bab711966e2f621810213b195dbc4ae1b2e391ec9c75c3cf8768bf47adf1f4"
MAX_TRUST = 8 * 1024 * 1024
TRUST_ROOT = Path(__file__).resolve().parents[1] / "release" / "trust"
CHECKSUM_NAME = "SHA256SUMS.txt"
MAX_NOTICE = 262144
FIXED_DATE = (1980, 1, 1, 0, 0, 0)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def text_bytes(path, role):
    need(path.is_file() and not path.is_symlink(), f"supply a reviewed regular {role} file")
    need(0 < path.stat().st_size <= MAX_NOTICE, f"{role} size out of bounds")
    b=path.read_bytes()
    decoded=b.decode("utf-8")
    need(decoded.strip() and "\0" not in decoded, f"{role} must be nonempty UTF-8")
    need(not re.search(r"(?im)^\s*(?:TODO|TBD|FIXME|PLACEHOLDER|INSERT HERE|REPLACE ME)\b|<(?:insert|replace|version|release[- _]?tag|copyright[- _]?holder)[^>]*>|\[(?:year|copyright[- _]?holder|release[- _]?tag)\]",decoded),
         f"unresolved template marker in {role}")
    folded=decoded.casefold()
    if role=="MIT license":
        need(all(term in folded for term in ("mit license", "permission is hereby granted", "the software is provided", "without warranty", "copyright")),
             "expected full MIT license text")
    elif role=="Read Me":
        need(all(term in folded for term in ("macbinary", "stuffit expander", "plugins")),
             "Read Me must identify the MacBinary/Expander and Plugins handoff")
    elif role=="Third-Party Notices":
        need(TRUST_NAME in decoded and "MPL" in decoded,
             f"notices must identify the adjacent {TRUST_NAME} and the MPL")
    return b

def stored(name):
    zi=zipfile.ZipInfo(name, FIXED_DATE)
    zi.create_system=3
    zi.external_attr=(stat.S_IFREG | 0o644) << 16
    return zi

def verify_zip(path, data):
    with zipfile.ZipFile(path) as z:
        need(z.namelist()==list(data), "archive name, order or allowlist mismatch")
        need(not z.comment and z.testzip() is None, "ZIP comment or CRC mismatch")
        for zi in z.infolist():
            expected=data[zi.filename]
            need(not zi.extra and not zi.comment and not zi.is_dir() and zi.flag_bits == 0,
                 "unexpected ZIP fields")
            need(zi.date_time==FIXED_DATE and zi.compress_type==zipfile.ZIP_STORED,
                 "unexpected wrapper time or compression")
            need(zi.create_system==3 and (zi.external_attr >> 16)==(stat.S_IFREG | 0o644),
                 "unexpected ZIP entry metadata")
            need(zi.file_size==len(expected) and zi.compress_size==zi.file_size,
                 "unexpected ZIP member length")
            need(z.read(zi)==expected, "ZIP member bytes changed")

def read_bounded(path, limit):
    need(path.is_file() and not path.is_symlink(), "expected a regular input file")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    need(0 < len(data) <= limit, "input size out of bounds")
    return data

def trust_manifest():
    raw = read_bounded(TRUST_ROOT / MANIFEST_NAME, MAX_NOTICE)
    need(sha(raw) == MANIFEST_SHA, "audited trust manifest changed; require review")
    return raw, json.loads(raw)["exact_allowlist_sha256"]

def verify_source_zip(data):
    raw, expected = trust_manifest()
    members = {}
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        infos = source.infolist()
        allow = set(expected) | {MANIFEST_NAME}
        need(len(infos) == len(allow) and {i.filename for i in infos} == allow,
             "corresponding trust source filenames do not match audit")
        need(not source.comment and sum(i.file_size for i in infos) <= MAX_TRUST,
             "source archive comment or size invalid")
        for i in infos:
            mode = stat.S_IFMT(i.external_attr >> 16)
            need(not i.is_dir() and mode in (0, stat.S_IFREG) and not (i.flag_bits & 1),
                 "unexpected source ZIP entry")
            contents = source.read(i)
            expected_sha = MANIFEST_SHA if i.filename == MANIFEST_NAME else expected[i.filename]
            need(sha(contents) == expected_sha, f"trust source checksum mismatch: {i.filename}")
            if i.filename == MANIFEST_NAME:
                need(contents == raw, "manifest bytes changed")
            members[i.filename] = contents
    canonical = {MANIFEST_NAME: raw, **{name: members[name] for name in sorted(expected)}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as out:
        for name, contents in canonical.items():
            out.writestr(stored(name), contents)
    need(buf.getvalue() == data, "source ZIP is not the exact canonical wrapper; use trust-source")
    return data

def write_zip(path, members):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED, allowZip64=False) as out:
        for name, data in members.items():
            out.writestr(stored(name), data)
    verify_zip(path, members)

def make_source(destination):
    destination = fresh_destination(destination, ".zip")
    raw, approved = trust_manifest()
    members = {MANIFEST_NAME: raw}
    for name, digest in sorted(approved.items()):
        data = read_bounded(TRUST_ROOT / name, MAX_TRUST)
        need(sha(data) == digest, f"staged source checksum mismatch: {name}")
        members[name] = data
    with tempfile.TemporaryDirectory(prefix="rbtls-source-", dir=destination.parent) as tmp:
        archive = Path(tmp) / destination.name
        write_zip(archive, members)
        verify_source_zip(read_bounded(archive, MAX_TRUST))
        os.link(archive, destination)
    print("Trust source SHA256", sha(destination.read_bytes()), destination.name)

def make(plugin, notices, mit_license, read_me, trust_source, destination):
    destination = fresh_destination(destination, ".zip")
    source_blob = verify_source_zip(read_bounded(trust_source, MAX_TRUST))
    approved={
        READ_ME_NAME:(read_me,"Read Me"),
        LICENSE_NAME:(mit_license,"MIT license"),
        NOTICE_NAME:(notices,"Third-Party Notices"),
    }
    docs={name:text_bytes(path,role) for name,(path,role) in approved.items()}
    profile=metadata(plugin)
    with tempfile.TemporaryDirectory(prefix="macbinary-outer-", dir=destination.parent) as tmp:
        temp=Path(tmp)
        transport=temp / PAYLOAD_NAME
        package(plugin,transport)
        inside=transport.read_bytes()
        verify_blob(inside,*profile)
        need(profile==metadata(plugin), "original plug-in changed during staging")
        need(all(text_bytes(path,role)==docs[name] for name,(path,role) in approved.items()),
             "approved text changed during staging")
        need(source_blob == read_bounded(trust_source, MAX_TRUST),
             "trust source ZIP changed during staging")
        members={PAYLOAD_NAME:inside,**docs,TRUST_NAME:source_blob}
        members[CHECKSUM_NAME]="".join(f"{sha(b)}  {n}\r\n" for n,b in members.items()).encode("ascii")
        zipped=temp/destination.name
        write_zip(zipped,members)
        os.link(zipped,destination)
    print("Outer SHA256",sha(destination.read_bytes()),destination.name)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    source = modes.add_parser("trust-source")
    source.add_argument("destination", type=Path)
    download = modes.add_parser("download")
    for arg in ("plugin", "full_reviewed_notices", "full_mit_license", "human_read_me",
                "corresponding_trust_source", "destination"):
        download.add_argument(arg, type=Path)
    a=parser.parse_args()
    try:
        if a.mode == "trust-source":
            make_source(a.destination)
        else:
            make(a.plugin,a.full_reviewed_notices,a.full_mit_license,a.human_read_me,
                 a.corresponding_trust_source,a.destination)
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError,subprocess.CalledProcessError) as e:
        parser.exit(1,f"ZIP preparation stopped: {e}\n")
