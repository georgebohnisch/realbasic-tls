#!/usr/bin/env python3
"""Prepare the audited Classic PPC source kit from separately obtained local inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
TRUST = HERE.parent / "trust"
ROOT = HERE.parents[1]
LIBRARIES = ("InterfaceLib", "ThreadsLib", "MathLib", "CarbonLib",
             "MSL_C_Carbon.Lib", "MSL_Runtime_PPC.Lib")
CANDIDATE_ORDER = ("mactls_raw_backend.c", "raw_client.c", "raw_socket.c",
                   "ot_context_owner.c", "rbtls_strict_policy.c", "classic_shared_provider.c",
                   "NativeSockets.cpp", "facade.c", "http_config.c", "scheduler.c",
                   "MacEntropyTransport.c", "http_fields.c")
ORIGINALS = {
    **{name: f"experimental/native-classes/core/{name}" for name in
       ("facade.c", "facade.h", "http_config.c", "http_config.h", "scheduler.c",
        "scheduler.h", "http_fields.c", "http_fields.h")},
    **{name: f"experimental/native-classes/sdk/{name}" for name in
       ("NativeSockets.cpp", "MacEntropyTransport.c", "MacEntropyTransport.h")},
    **{f"{dst}/{stem}.{ext}": f"{src}/{stem}.{ext}"
       for stem, src in (
           ("mactls_raw_backend", "experimental/raw-tls"),
           ("raw_client", "experimental/raw-tls"),
           ("raw_socket", "experimental/raw-tls"),
           ("ot_context_owner", "experimental/raw-tls/strict"),
           ("classic_shared_provider", "experimental/paired"))
       for dst, ext in (("Sources", "c"), ("Headers", "h"))},
    "Headers/classic_raw_provider.h": "experimental/raw-tls/strict/classic_raw_provider.h",
}
PREFIX = """#define REALBASIC_TLS_PRIVATE_NATIVE_SOCKET_BINDING 1
#define REALBASIC_TLS_EXPERIMENTAL_PAIRED 1
#define REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE 1
#define REALBASIC_TLS_PAIRED_PUBLIC_CANDIDATE 1
#ifdef __cplusplus
#include <MacHeaders.c>
#else
#define TARGET_API_MAC_CARBON 1
#define CARBON 1
#include <Carbon.h>
#include <Movies.h>
#include "ostls_cw8_prefix.h"
#endif
"""


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def cr(blob):
    if b"\r" in blob:
        raise ValueError("CR in LF-only input")
    return blob.replace(b"\n", b"\r")


def run(*args):
    subprocess.run([sys.executable, *map(str, args)], check=True)


def prepare(root, mactls, sdk, template, out):
    if not out.is_absolute() or not out.resolve().is_relative_to(Path("/tmp").resolve()):
        raise ValueError("use a fresh absolute path below private /tmp")
    if out.exists() or out.is_symlink():
        raise ValueError("refusing an existing output")
    sys.path.insert(0, str(root / "tools"))
    sys.path.insert(0, str(root / "experimental/raw-tls/strict"))
    sys.dont_write_bytecode = True
    import prepare_classic as cw
    import prepare_strict_mactls as strict
    from stage_delta import stage

    with tempfile.TemporaryDirectory(prefix="rbtls-rc-build-", dir=out.parent) as scratch:
        scratch = Path(scratch)
        base = scratch / "sdk-prototype"
        run(root / "tools/prepare_classic.py", "--mactls", mactls, "--sdk", sdk,
            "--template", template, "--out", base)
        proto = json.loads((base/"BUILD-MANIFEST.json").read_text())
        payload = {loc: (base/loc).read_bytes() for loc in proto["sha256"]}
        for loc in ("HTTPSPlugin.cpp", "NativeBridge.c", "NativeBridge.h", "REALBasicTLS.xml"):
            del payload[loc]
        for loc in ("https_adapter.c", "https_adapter.h", "Sources/ostls_b3_anchors.c"):
            payload[loc] = cr(payload[loc])
        for loc, relative in ORIGINALS.items():
            src = (root/relative).read_bytes()
            payload[loc] = src if "/strict/" in relative else cr(src)
        for name, transform in strict.TRANSFORM.items():
            blob = (mactls/"os9"/name).read_bytes()
            if digest(blob) != strict.PIN[name]:
                raise ValueError("pinned upstream file changed: " + name)
            payload[("Sources/" if name.endswith(".c") else "Headers/")+name] = cr(
                transform(blob.decode("utf-8")).encode("utf-8"))
        for file, folder in (("rbtls_strict_policy.c", "Sources"),
                             ("rbtls_strict_policy.h", "Headers")):
            payload[folder+"/"+file] = (root/"experimental/raw-tls/strict"/file).read_bytes()
        payload["MixedPrefix.h"] = cr(PREFIX.encode("ascii"))
        files = [(name, kind) for name, kind in proto["link_inputs"]
                 if kind == "Text" and name not in {"HTTPSPlugin.cpp", "NativeBridge.c"}]
        files += [(name, "Text") for name in CANDIDATE_ORDER]
        files += [(name, "Library") for name in LIBRARIES]

        cw.TARGET, cw.OUTFILE = "RBTLSMacEntropyRC", "REALBasic TLS"
        xml = ET.fromstring(cw.make_xml(template, files))
        group = xml.find("GROUPLIST/GROUP/NAME")
        if group is None:
            raise ValueError("missing Classic target group")
        for row in xml.findall("TARGETLIST/TARGET/SETTINGLIST/SETTING"):
            if row.findtext("NAME") in {"MWFrontEnd_C_booltruefalse", "MWLinker_PPC_linkmap"}:
                row.find("VALUE").text = "1"
        ET.indent(xml, space="  ")
        prolog = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n<?codewarrior exportversion="1.0.1" ideversion="5.0" ?>\n'
        payload[cw.TARGET + ".xml"] = cr(
            (prolog + ET.tostring(xml, encoding="unicode", short_empty_elements=False)).encode())
        candidate = scratch/"rc-before-nomsl"
        for relative, blob in payload.items():
            dest = candidate/relative
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(blob)
        entropy = {
            "ostls_entropy.c": "04722e427cfac5c4a18a3ff1ba16bcaef42a9defc491c290fd83eb69c1d57d07",
            "ostls_entropy.h": "357be44ede1dc447e6580920aafa8f6e10b2295c09aca2f0896b36a5177bf1d9",
        }
        (candidate/"BUILD-MANIFEST.json").write_text(json.dumps({
            "macTLS": cw.PIN, "candidate_only": True, "external_seed_source": False,
            "private_fixture_route_and_trust": False, "link_inputs": files,
            "entropy_sources_exact_sha256": entropy,
            "sha256": {loc: digest(blob) for loc, blob in sorted(payload.items())},
        }))
        kit = scratch/"rc"
        stage(candidate, kit, wide_shift=True)
        no_msl_manifest = kit/"PRIVATE-NOMSL-MANIFEST.json"
        metadata = json.loads(no_msl_manifest.read_text())
        trust_manifest = json.loads((TRUST/"SOURCE-MANIFEST.json").read_text())
        for relative, sha in trust_manifest["exact_allowlist_sha256"].items():
            if digest((TRUST/relative).read_bytes()) != sha:
                raise ValueError("staged trust source/notice mismatch: "+relative)
        for folder, ext in (("Sources", "c"), ("Headers", "h")):
            rel = f"{folder}/ostls_b3_anchors.{ext}"
            data = cr((TRUST/f"refresh/ostls_b3_anchors.{ext}").read_bytes())
            (kit/rel).write_bytes(data)
            metadata["sha256"][rel] = digest(data)
        lock = json.loads((HERE/"AUDITED-NATIVE-INPUTS.json").read_text())
        actual = metadata["sha256"]
        expected = lock["sha256"]
        mismatches = sorted(p for p in actual.keys()|expected.keys()
                            if actual.get(p) != expected.get(p))
        if mismatches:
            raise ValueError("not the audited exact input set: "+", ".join(mismatches))
        metadata.update({"anchors_sha256": actual["Sources/ostls_b3_anchors.c"],
                         "trust_snapshot": trust_manifest["snapshot"],
                         "source_snapshot_byte_equal": True})
        no_msl_manifest.write_text(json.dumps(metadata, indent=2, sort_keys=True)+"\n")
        kit.rename(out)
    print(f"Verified {len(expected)} inputs; private Classic source kit ready, not linked or run")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--mactls", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    try:
        prepare(a.source_root, a.mactls, a.sdk, a.template, a.out)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"preparation stopped: {exc}\n")


if __name__ == "__main__":
    main()
