#!/usr/bin/env python3
"""Rebuild the exact default-trust Classic chunked candidate in private scratch."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
from xml.etree import ElementTree as ET


DONOR_MANIFEST = "PRIVATE-TICKET-MANIFEST.json"
NEW_MANIFEST = "PRIVATE-CHUNKED-MANIFEST.json"
MODIFIED = {
    "https_adapter.c": (
        "fd40e2a48872eebe7cc27ef64c62f7d767420e2427073eacbc0c73f46144f4b8",
        "313ec87abe132eb0ee9f7098a002e0ae8a3a3e60a887f47b1c137da475083cfc"),
    "https_adapter.h": (
        "4ef365ee1b77277081ac685930072b4c445c83c2ed3a3f829d84495f3ed61c88",
        "e57a83a0e2558a0b35be375bdd1360527b9efa06090027e19cff9d928e1120bc"),
}
HERE = Path(__file__).resolve().parent
OLD = "RBTLSNoMSLTicketsQA"
OLD_OUTPUT = "RBTLS NoMSL Tickets QA"
NEW = "RBTLSNoMSLChunksQA"
NEW_OUTPUT = "RBTLS NoMSL Chunks QA"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def files(root):
    found = set()
    for p in root.rglob("*"):
        need(not p.is_symlink(), f"symlink rejected: {p.name}")
        if not p.is_dir():
            need(p.is_file(), f"not regular: {p.name}")
            found.add(str(p.relative_to(root)))
    return found


def verify_project(blob, target, output, order):
    xml = ET.fromstring(blob)
    t = xml.find("TARGETLIST/TARGET")
    setting = {r.findtext("NAME"): r.findtext("VALUE") for r in t.findall("SETTINGLIST/SETTING")}
    need(t.findtext("NAME")==target and setting["Targetname"]==target and
         setting["MWProject_PPC_outfile"]==output and
         setting["MWLinker_PPC_linkmap"]=="1" and
         setting["MWProject_PPC_rsrctype"]=="PLPC" and
         xml.findtext("TARGETORDER/ORDEREDTARGET/NAME")==target,
         "CodeWarrior project identity or link class differs")
    need([r.text for r in xml.iter("TARGETNAME")]==[target]*len(order),
         "CodeWarrior group references differ")
    for xpath in ("TARGETLIST/TARGET/FILELIST/FILE", "TARGETLIST/TARGET/LINKORDER/FILEREF",
                  "GROUPLIST/GROUP/FILEREF"):
        need([r.findtext("PATH") for r in xml.findall(xpath)]==order,
             "CodeWarrior file/link/group order differs")


def stage(donor, destination):
    old, old_output, new, new_output = OLD, OLD_OUTPUT, NEW, NEW_OUTPUT
    adapter = HERE / "chunked"
    parent_raw = (HERE / "AUDITED-TICKET-INPUTS.json").read_bytes()
    parent = json.loads(parent_raw)
    lock = json.loads((HERE / "AUDITED-CHUNKED-INPUTS.json").read_text())
    need(sha(parent_raw) == lock["parent_ticket_lock_sha256"],
         "audited ticket parent lock differs")
    need(donor.is_dir() and not donor.is_symlink(), "choose exact regular donor directory")
    need(destination.is_absolute() and
         destination.parent.resolve().is_relative_to(Path("/private/tmp").resolve()),
         "fresh absolute output under private scratch required")
    need(not destination.exists() and not destination.is_symlink(), "output already exists")
    raw = (donor/DONOR_MANIFEST).read_bytes()
    proof = json.loads(raw)
    order = proof["ordered_inputs"]
    hashes = proof["sha256"]
    need(proof["fixture_variant"] is False, "fixture donor prohibited")
    need(order == parent["ordered_inputs"] == lock["ordered_inputs"] and
         hashes == parent["payload_sha256"] and
         proof["new_project"] == parent["project"] == old+".xml" and
         proof["upstream_macTLS"] == parent["upstream_mactls"] and
         proof["trust_snapshot"] == lock["trust_snapshot"] == parent["trust_snapshot"] and
         proof["eof_overlay"] is False and proof["ticket_cache"] is False and
         proof["ticket_fragmentation_supported"] is False and
         len(order)==len(set(order))==149 and len(hashes)==210 and
         set(order).isdisjoint({"MSL_C_Carbon.Lib", "MSL_Runtime_PPC.Lib"}),
         "donor does not match the audited default-trust ticket lock")
    need(files(donor)==set(hashes)|{DONOR_MANIFEST}, "unexpected donor paths")
    payload = {}
    for name, digest in sorted(hashes.items()):
        relative = Path(name)
        need(not relative.is_absolute() and ".." not in relative.parts and
             (donor/relative).resolve().is_relative_to(donor.resolve()),
             "unsafe ticket payload path")
        blob = (donor/name).read_bytes()
        need(sha(blob)==digest, f"donor digest differs: {name}")
        payload[name] = blob
    old_project, new_project = old+".xml", new+".xml"
    original = payload.pop(old_project)
    verify_project(original, old, old_output, order)
    payload[new_project] = original.replace(old.encode(),new.encode()).replace(
        old_output.encode(),new_output.encode())
    verify_project(payload[new_project], new, new_output, order)
    need(new.encode() not in original and old.encode() not in payload[new_project] and
         payload[new_project].replace(new.encode(),old.encode()).replace(
             new_output.encode(),old_output.encode())==original, "unexpected XML edit")
    for name,(original_sha,new_sha) in sorted(MODIFIED.items()):
        need(sha(payload[name])==original_sha, "unexpected old adapter bytes")
        blob = (adapter/name).read_bytes()
        need(b"\r" not in blob and blob.endswith(b"\n"), "adapter input must have LF endings")
        blob = blob.replace(b"\n",b"\r")
        need(sha(blob)==new_sha, "adapter bytes differ from host-tested delta")
        payload[name] = blob
    need(len(payload)==210 and {name for name in hashes.keys() & payload.keys()
         if sha(payload[name])!=hashes[name]}==set(MODIFIED), "unintended donor delta")
    manifest = {
        "purpose":"private native chunked HTTP verification",
        "private_candidate_only":True, "local_output_linked":False,
        "local_runtime_executed":False, "fixture_variant":False,
        "parent_ticket_manifest_sha256":sha(raw),
        "parent_ticket_lock_sha256":sha(parent_raw), "parent_project":old_project,
        "new_project":new_project, "native_output":new_output,
        "source_delta":sorted(MODIFIED), "ordered_inputs":order, "link_count":len(order),
        "payload_file_count":len(payload), "trust_snapshot":proof["trust_snapshot"],
        "anchors_sha256":proof["anchors_sha256"], "eof_overlay":proof["eof_overlay"],
        "ticket_fragmentation_supported":proof["ticket_fragmentation_supported"],
        "sha256":{name:sha(blob) for name,blob in sorted(payload.items())},
    }
    need(manifest["sha256"] == lock["payload_sha256"] and
         manifest["new_project"] == lock["project"] and
         manifest["native_output"] == lock["output"] and
         manifest["payload_file_count"] == lock["payload_file_count"] and
         manifest["link_count"] == lock["link_input_count"] and
         manifest["source_delta"] == lock["source_delta"],
         "generated candidate differs from exact native audit lock")
    result=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
    with tempfile.TemporaryDirectory(prefix="rbtls-chunked-stage-",dir=destination.parent) as tmp:
        tree=Path(tmp)/"verified"
        tree.mkdir()
        for name,blob in payload.items():
            p=tree/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(blob)
            need(sha(p.read_bytes())==manifest["sha256"][name], "written digest differs")
        (tree/NEW_MANIFEST).write_bytes(result)
        need(files(tree)==set(payload)|{NEW_MANIFEST}, "staged path mismatch")
        need(not destination.exists() and not destination.is_symlink(), "output already exists")
        tree.rename(destination)
    print(f"{new}: {len(payload)} verified inputs, {len(order)} ordered links; staged only")
    print("manifest SHA-256", sha(result))


if __name__=="__main__":
    arg=argparse.ArgumentParser(description=__doc__)
    for name in ("donor", "destination"):
        arg.add_argument(name, type=Path)
    a = arg.parse_args()
    try:
        stage(a.donor, a.destination)
    except (OSError, ValueError, KeyError, ET.ParseError) as e:
        arg.exit(1, f"staging stopped: {e}\n")
