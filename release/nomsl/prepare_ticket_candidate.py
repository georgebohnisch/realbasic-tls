#!/usr/bin/env python3
"""Rebuild the audited default-trust ticket candidate from an exact local base kit."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
from xml.etree import ElementTree as ET

HERE=Path(__file__).resolve().parent
OLD_TARGET="RBTLSNoMSLRC"
TARGET="RBTLSNoMSLTicketsQA"
OUTPUT="RBTLS NoMSL Tickets QA"
LINK_SRC="rbtls_ticket_discard.c"
CHANGED="Sources/ostls_async.c"
NEW_SOURCE="Sources/"+LINK_SRC
NEW_HEADER="Headers/rbtls_ticket_discard.h"
PROLOG='<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n<?codewarrior exportversion="1.0.1" ideversion="5.0" ?>\n'

def digest(blob):
    return hashlib.sha256(blob).hexdigest()

def require(test, message):
    if not test:
        raise ValueError(message)

def cr(blob):
    return blob.replace(b"\n", b"\r")

def stage(repo, baseline, target):
    require(target.is_absolute() and target.resolve().is_relative_to(Path('/private/tmp').resolve()), 'output must be under a fresh absolute /tmp path')
    require(not target.exists() and (not target.is_symlink()), 'output already exists')
    lock=repo/"release/nomsl/AUDITED-NATIVE-INPUTS.json"
    raw_lock=lock.read_bytes()
    audit=json.loads(raw_lock)
    expected=audit["sha256"]
    require(len(expected) == 208 and audit['link_input_count'] == 148 and (audit['project'] == OLD_TARGET + '.xml'), 'baseline lock has unexpected target or file count')
    metadata=(baseline/"PRIVATE-NOMSL-MANIFEST.json").read_bytes()
    donor=json.loads(metadata)
    require(donor['candidate_only'] is True and donor['fixture_variant'] is False, 'only a default-trust, non-fixture donor is accepted')
    require(donor['includes_original_wide_shift'] is True, 'baseline omits the audited wide-shift provider')
    old_target, new_target, output = OLD_TARGET, TARGET, OUTPUT
    project_name = audit["project"]
    require(donor['source_snapshot_byte_equal'] is True, 'donor was not produced by the exact baseline recipe')
    require(donor['sha256'] == expected and donor['trust_snapshot'] == audit['trust_snapshot'], 'baseline input or trust metadata differs')
    manifest_name="PRIVATE-NOMSL-MANIFEST.json"
    require(set((str(p.relative_to(baseline)) for p in baseline.rglob('*') if not p.is_dir())) == set(expected) | {manifest_name}, 'unexpected or missing path in baseline kit')
    src={}
    for rel, sha in sorted(expected.items()):
        p=baseline/rel
        require(p.resolve().is_relative_to(baseline.resolve()) and (not p.is_symlink()) and p.is_file(), 'unsafe baseline file path')
        blob=p.read_bytes()
        require(digest(blob) == sha, rel)
        src[rel]=blob
    require(digest(src[CHANGED]) == 'e39ca342dcac7a467f81e90dd26c15e314fb2fe4e6ccff948e741e9561435527', 'unexpected original async source hash')
    blocks=runpy.run_path(str(repo/"experimental/paired/stage_ticket_discard.py"))
    def replace_once(blob, a, b):
        require(blob.count(a) == 1, 'expected exactly one reviewed source marker')
        return blob.replace(a,b,1)
    changed=src[CHANGED].decode("utf-8").replace("\r","\n")
    guard=blocks["HEADER"]+"""
#ifndef REALBASIC_TLS_EXPERIMENTAL_PAIRED
#error Private ticket discard candidate requires paired target.
#endif
#include "rbtls_ticket_discard.h"
"""
    changed=replace_once(changed,blocks["HEADER"],guard)
    changed=replace_once(changed,blocks["FAIL_CLOSED"],blocks["DISCARD"])
    changed=replace_once(changed, """ * delivery; post-handshake handshake records (NewSessionTicket /
 * KeyUpdate) are discarded; alerts close or fail. Returns 1 if a record
""", """ * delivery; complete authenticated NewSessionTicket messages are
 * discarded without enabling resumption; other post-handshake messages
 * fail. Alerts close or fail. Returns 1 if a record
""")
    existing=dict(src)
    src[CHANGED]=cr(changed.encode("utf-8"))
    require(digest(src[CHANGED]) == '0acdfa52816ee5ad633e62596aa10a798e8513e72854f7fdb43d24fab7d80d89', 'ticket-patched source hash differs')
    for rel,sha in [(NEW_SOURCE,"630ce86b1b73da0fbb6a02c1b9fad96114690159aa00be074323f58f0454d446"),
                    (NEW_HEADER,"32141887db2935ef629f10a6a0495240d5613954f1e205e0a39044570d000a73")]:
        require(rel not in src, 'ticket path already present')
        blob=(repo/"experimental/paired"/Path(rel).name).read_bytes()
        require(b'\r' not in blob, 'ticket source must have LF-only line endings')
        src[rel]=cr(blob)
        require(digest(src[rel]) == sha, 'ticket source hash differs')
    xml=ET.fromstring(src.pop(project_name))
    t=xml.find("TARGETLIST/TARGET")
    require(t.findtext('NAME') == old_target, 'wrong baseline PPC XML target')
    group=xml.find("GROUPLIST/GROUP")
    parents=((t.find("FILELIST"),"FILE"),(t.find("LINKORDER"),"FILEREF"),(group,"FILEREF"))
    original_order=donor["ordered_inputs"]
    require(len(set(original_order)) == len(original_order) == 148, 'ambiguous baseline library/source order')
    require('MSL_C_Carbon.Lib' not in original_order and 'MSL_Runtime_PPC.Lib' not in original_order, 'MSL archive in baseline')
    require(LINK_SRC not in original_order, 'ticket parser already in baseline link order')
    new_order=list(original_order)
    new_order.insert(original_order.index("ostls_async.c")+1,LINK_SRC)
    for root,tag in parents:
        require([n.findtext('PATH') for n in root.findall(tag)] == original_order, 'baseline project sections disagree')
        old=next(n for n in root.findall(tag) if n.findtext("PATH")=="ostls_async.c")
        new=copy.deepcopy(old)
        new.find("PATH").text=LINK_SRC
        root.insert(list(root).index(old)+1,new)
        require([n.findtext('PATH') for n in root.findall(tag)] == new_order, 'ticket insertion changed expected project section order')
    settings={row.findtext("NAME"):row.find("VALUE") for row in t.findall("SETTINGLIST/SETTING")}
    require(settings['MWLinker_PPC_linkmap'].text == '1', 'required resolved linker map disabled')
    require(settings['MWLinker_PPC_mainname'].text == 'main' and settings['MWProject_PPC_rsrctype'].text == 'PLPC', 'unexpected CFM entry or resource')
    settings["Targetname"].text=new_target
    settings["MWProject_PPC_outfile"].text=output
    t.find("NAME").text=new_target
    xml.find("TARGETORDER/ORDEREDTARGET/NAME").text=new_target
    group.find("NAME").text="Private ticket-only candidate"
    for n in group.findall("FILEREF/TARGETNAME"):
        require(n.text == old_target, 'unexpected CodeWarrior project group target')
        n.text=new_target
    require(list(xml.iter('TARGETNAME')) and all((n.text == new_target for n in xml.iter('TARGETNAME'))), 'generated CodeWarrior project targets disagree')
    ET.indent(xml, space="  ")
    project=new_target+".xml"
    src[project]=cr((PROLOG+ET.tostring(xml,encoding="unicode",short_empty_elements=False)).encode("utf-8"))
    require(len(src) == 210 and len(set(new_order)) == 149, 'unexpected ticket candidate input count')
    require(set(src) - set(existing) == {NEW_SOURCE, NEW_HEADER, project}, 'unexpected added payload file')
    require(set(existing) - set(src) == {project_name}, 'unexpected removed payload file')
    require({rel for rel in src.keys() & existing.keys() if src[rel] != existing[rel]} == {CHANGED}, 'additional baseline payload changed')
    actual={rel:digest(blob) for rel,blob in sorted(src.items())}
    version = json.loads((HERE/"AUDITED-TICKET-INPUTS.json").read_text())
    require(version['payload_sha256'] == actual, 'native payload lock differs')
    require(version['ordered_inputs'] == new_order, 'native linker order differs')
    require(version['baseline_lock_sha256'] == digest(raw_lock), 'baseline lock differs')
    require(version['trust_snapshot'] == audit['trust_snapshot'], 'trust snapshot differs')
    require(version["project"] == project and version["output"] == output,
            "audited project identity differs")
    require(version["payload_file_count"] == len(src)
            and version["link_input_count"] == len(new_order),
            "audited input counts differ")
    output_manifest={
        "purpose":"private separate native ticket-only candidate for verification",
        "private_candidate_only":True, "local_output_linked":False, "local_runtime_executed":False,
        "audited_baseline_lock_sha256":digest(raw_lock), "baseline_manifest_sha256":digest(metadata),
        "upstream_macTLS":donor["macTLS"], "trust_snapshot":donor.get("trust_snapshot"),
        "anchors_sha256":donor["anchors_sha256"], "seed_provider_changed":False, "trust_policy_changed":False,
        "fixture_variant":False, "eof_overlay":False, "ticket_cache":False,
        "ticket_fragmentation_supported":False, "has_msl_delta":False,
        "added_files":[NEW_SOURCE,NEW_HEADER], "modified_baseline_source":CHANGED,
        "old_project":project_name, "new_project":project, "native_output":output,
        "ordered_inputs":new_order, "link_count":len(new_order), "payload_file_count":len(src),
        "sha256":actual,
    }
    result=json.dumps(output_manifest,indent=2,sort_keys=True)+"\n"
    with tempfile.TemporaryDirectory(prefix="rbtls-ticket-native-",dir=target.parent) as temp:
        tree=Path(temp)/"verified"
        tree.mkdir(mode=0o700)
        for rel,blob in sorted(src.items()):
            p=tree/rel
            p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            p.write_bytes(blob)
            require(digest(p.read_bytes()) == actual[rel], 'private staged payload read-back mismatch')
        (tree/"PRIVATE-TICKET-MANIFEST.json").write_text(result)
        tree.rename(target)
    print(f"{new_target}: 210 verified payload files, 149 ordered link inputs; staged only")
    print("manifest SHA-256", digest(result.encode()))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exact_canonical_baseline_kit",type=Path)
    parser.add_argument("fresh_private_output",type=Path)
    ns=parser.parse_args()
    try:
        stage(HERE.parents[1], ns.exact_canonical_baseline_kit.resolve(), ns.fresh_private_output)
    except (OSError, ValueError, KeyError, ET.ParseError) as e:
        parser.exit(1, f"staging stopped: {e}\n")
