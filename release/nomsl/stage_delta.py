#!/usr/bin/env python3
"""Reproducible private no-MSL Classic source kit from a verified candidate."""
import argparse
import hashlib
import json
import xml.etree.ElementTree as et
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "36596d300673d811cd11747e681bcd8ec907850c"
REMOVED = ("MSL_C_Carbon.Lib", "MSL_Runtime_PPC.Lib")
ADDED = ("RBTLSPortable.c", "RBTLSPortable.h", "RBTLSRuntimeBoundary.c", "RBTLSCFMBridge.c")
LC = "iso8859-1"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def stage(base, output, wide_shift=False):
    if output.exists() or output.is_symlink() or not output.resolve().is_relative_to(Path("/tmp").resolve()):
        raise ValueError("Require a fresh private /tmp output directory")
    raw = (base / "BUILD-MANIFEST.json").read_bytes()
    donor = json.loads(raw)
    if (donor["macTLS"] != PIN or not donor["candidate_only"] or donor["external_seed_source"]
            or len(donor["link_inputs"]) != 147 or len(donor["sha256"]) != 204):
        raise ValueError("snapshot preconditions mismatch")
    fixture = donor["private_fixture_route_and_trust"]
    if type(fixture) is not bool:
        raise ValueError("Invalid fixture flag")
    old = "RBTLSMacEntropyVM" if fixture else "RBTLSMacEntropyRC"
    new = "RBTLSNoMSLVM" if fixture else "RBTLSNoMSLRC"
    output_name = "RBTLS NoMSL VM" if fixture else "RBTLS NoMSL RC"
    oldxml = old + ".xml"
    newxml = new + ".xml"
    original = {}
    for name, sha in donor["sha256"].items():
        p = Path(name)
        src = base / p
        if p.is_absolute() or ".." in p.parts or not src.resolve().is_relative_to(base.resolve()):
            raise ValueError("unsafe manifest path " + name)
        if src.is_symlink():
            raise ValueError("unexpected symlink " + name)
        blob = src.read_bytes()
        if digest(blob) != sha:
            raise ValueError("baseline hash mismatch: " + name)
        original[name] = blob
    expected_entropy = donor["entropy_sources_exact_sha256"]
    if set(expected_entropy) != {"ostls_entropy.c", "ostls_entropy.h"} or any(
        digest(original[("Sources/" if name.endswith(".c") else "Headers/") + name]
               .replace(b"\r", b"\n")) != want
        for name, want in expected_entropy.items()
    ):
        raise ValueError("entropy inputs not byte-equivalent to pinned hashes")
    expected_anchor = digest(original["Sources/ostls_b3_anchors.c"])
    if fixture != (b"Test root only; no public trust store and no private key." in original["Sources/ostls_b3_anchors.c"]):
        raise ValueError("trust variant mismatch")
    mapped = original["Sources/ostls_async.c"]
    # The unbounded C interface is called with a fixed 250-character
    # precision + colon + <=5 decimal port bytes, into a 280-byte buffer.
    if mapped.count(b'sprintf(conn->host_port, "%.250s:%u"') != 1:
        raise ValueError("live sprintf call needs an exact review")
    if mapped.count(b"host_port[280]") != 1:
        raise ValueError("sprintf destination size needs an exact review")
    expected = [tuple(row) for row in donor["link_inputs"]]
    real = et.fromstring(original[oldxml])
    t = real.find("TARGETLIST/TARGET")
    if t is None or t.findtext("NAME") != old:
        raise ValueError("wrong CodeWarrior XML")
    have = [(row.findtext("PATH"), row.findtext("FILEKIND")) for row in t.findall("FILELIST/FILE")]
    if have != expected or [f.findtext("PATH") for f in t.findall("LINKORDER/FILEREF")] != [x[0] for x in expected]:
        raise ValueError("CodeWarrior XML does not match reviewed input order")
    settings = {row.findtext("NAME"):row.find("VALUE") for row in t.findall("SETTINGLIST/SETTING")}
    if settings["MWLinker_PPC_linkmap"].text != "1":
        raise ValueError("native link map is required")
    if settings["MWLinker_PPC_mainname"].text != "main" or settings["MWProject_PPC_rsrctype"].text != "PLPC":
        raise ValueError("unexpected CFM entry or resource")
    settings["Targetname"].text = new
    settings["MWProject_PPC_outfile"].text = output_name
    t.find("NAME").text = new
    real.find("TARGETORDER/ORDEREDTARGET/NAME").text = new
    group = real.find("GROUPLIST/GROUP")
    group.find("NAME").text = "Private no-MSL macEntropy experiment"
    for n in group.findall("FILEREF/TARGETNAME"):
        n.text = new
    for tag, parent in (("FILE", t.find("FILELIST")), ("FILEREF",t.find("LINKORDER")), ("FILEREF",group)):
        if tuple(node.findtext("PATH") for node in parent.findall(tag) if node.findtext("PATH") in REMOVED) != REMOVED:
            raise ValueError("MSL entries missing, duplicated, or reordered")
        for node in list(parent.findall(tag)):
            if node.findtext("PATH") in REMOVED:
                parent.remove(node)
        first_lib = next(i for i,node in enumerate(parent) if node.findtext("PATH") == "InterfaceLib")
        for offset, name in enumerate(a for a in ADDED if a.endswith(".c")):
            node = et.Element(tag)
            if parent is group:
                et.SubElement(node, "TARGETNAME").text = new
            for child, value in (("PATHTYPE","Name"),("PATH",name),("PATHFORMAT","MacOS")):
                et.SubElement(node, child).text = value
            if tag == "FILE":
                et.SubElement(node, "FILEKIND").text = "Text"
                et.SubElement(node, "FILEFLAGS").text = "Debug"
            parent.insert(first_lib+offset,node)
    paths = [node.findtext("PATH") for node in t.findall("LINKORDER/FILEREF")]
    if len(paths) != 148 or len(paths) != len(set(paths)):
        raise ValueError("wrong no-MSL link input count")
    for tag in ("TARGETLIST/TARGET/FILELIST/FILE", "GROUPLIST/GROUP/FILEREF"):
        if [n.findtext("PATH") for n in real.findall(tag)] != paths:
            raise ValueError("mismatched no-MSL project sections")
    et.indent(real, space="  ")
    prefix = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n<?codewarrior exportversion="1.0.1" ideversion="5.0" ?>\n'
    new_payload = {k:v for k,v in original.items() if k != oldxml}
    for file in ADDED:
        if file in new_payload:
            raise ValueError("compat name collision")
        raw_file = (HERE / file).read_bytes()
        if file == "RBTLSCFMBridge.c" and wide_shift:
            raw_file += (HERE / "RBTLSWideShift.inc").read_bytes()
        if b"\r" in raw_file:
            raise ValueError("compat source not LF-only")
        new_payload[file] = raw_file.replace(b"\n", b"\r")
    new_payload[newxml] = (prefix+et.tostring(real,encoding="unicode",short_empty_elements=False)).replace("\n","\r").encode("utf-8")
    # Deliberate guard: no prefix, upstream, vendor SDK glue, test transport,
    # certificate data, headers, classes, or source overlays changed.
    if {k for k,v in original.items() if new_payload.get(k) != v} != {oldxml}:
        raise ValueError("audit contract violated: a baseline source changed")
    own_files = {}
    for k, blob in sorted(new_payload.items()):
        p = output / k
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.write_bytes(blob)
        if k in ADDED:
            own_files[k] = digest(blob)
    (output / "PRIVATE-NOMSL-MANIFEST.json").write_text(json.dumps({
        "candidate_only": True,
        "fixture_variant": fixture,
        "baseline_manifest_sha256": digest(raw),
        "macTLS": PIN,
        "anchors_sha256": expected_anchor,
        "entropy_sources_exact_sha256": expected_entropy,
        "ordered_inputs": paths,
        "changed_baseline_file": oldxml,
        "removed_libs": list(REMOVED),
        "own_compatibility_files": own_files,
        "native_link_verified": False,
        "includes_original_wide_shift": wide_shift,
        "sha256": {k:digest(v) for k,v in sorted(new_payload.items())},
    }, sort_keys=True, indent=2) + "\n")
    print(f"{new}: {len(paths)} ordered inputs, {len(original)-1} baseline files unchanged; staged only")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--wide-shift", action="store_true")
    args=p.parse_args()
    stage(args.candidate,args.output,args.wide_shift)
