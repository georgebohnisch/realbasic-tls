#!/usr/bin/env python3
"""Build a LOCAL CodeWarrior import kit from separately obtained inputs."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib
import xml.etree.ElementTree as E

ROOT = Path(__file__).resolve().parents[1]
PIN = "36596d300673d811cd11747e681bcd8ec907850c"
BEAR = "7bea48e5e850ab4cafbe68d3765cdaba13a86d6f"
LIBS = ("InterfaceLib", "ThreadsLib", "MathLib", "CarbonLib",
        "MSL_C_Carbon.Lib", "MSL_Runtime_PPC.Lib")
TARGET = "REALBasicTLS"
OUTFILE = "REALBasic TLS"
OWN = ("HTTPSPlugin.cpp", "MixedPrefix.h", "NativeBridge.c",
       "NativeBridge.h", "https_adapter.c", "https_adapter.h")


def make_xml(template, files):
    node = E.parse(template).getroot().find("TARGETLIST/TARGET")
    if node is None:
        raise ValueError("Provide a CodeWarrior-exported Classic PPC SDK project")
    t = copy.deepcopy(node)
    t.find("NAME").text = TARGET
    settings = t.find("SETTINGLIST")
    by_name = {n.findtext("NAME"): n for n in settings}
    for key, value in {
        "Targetname": TARGET, "MWFrontEnd_C_prefixname": "MixedPrefix.h",
        "CodeCompletionPrefixFileName": "MixedPrefix.h",
        "MWProject_PPC_outfile": OUTFILE, "MWProject_PPC_filetype": "RBPl",
        "MWProject_PPC_rsrctype": "PLPC", "MWProject_PPC_rsrcheader": "Native",
    }.items():
        by_name[key].find("VALUE").text = value
    # Preserve the SDK export's first, project-relative source search path.
    # Installed vendor system paths stay local and are supplied by CodeWarrior.
    if "UserSearchPaths" in by_name:
        paths = by_name["UserSearchPaths"]
        for child in paths.findall("SETTING")[1:]:
            paths.remove(child)
    for tag in ("FILELIST", "LINKORDER"):
        item = t.find(tag)
        if item is not None:
            t.remove(item)
    filelist = E.SubElement(t, "FILELIST")
    linkorder = E.SubElement(t, "LINKORDER")
    root = E.Element("PROJECT")
    E.SubElement(root, "TARGETLIST").append(t)
    order = E.SubElement(root, "TARGETORDER")
    E.SubElement(E.SubElement(order, "ORDEREDTARGET"), "NAME").text = TARGET
    group = E.SubElement(E.SubElement(root, "GROUPLIST"), "GROUP")
    E.SubElement(group, "NAME").text = "Native public-data prototype"
    for filename, kind in files:
        f = E.SubElement(filelist, "FILE")
        lr = E.SubElement(linkorder, "FILEREF")
        gr = E.SubElement(group, "FILEREF")
        E.SubElement(gr, "TARGETNAME").text = TARGET
        for n in (f, lr, gr):
            E.SubElement(n, "PATHTYPE").text = "Name"
            E.SubElement(n, "PATH").text = filename
            E.SubElement(n, "PATHFORMAT").text = "MacOS"
        E.SubElement(f, "FILEKIND").text = kind
        E.SubElement(f, "FILEFLAGS").text = "Debug"
    E.indent(root, space="  ")
    # The CW8 importer does not handle self-closing empty values correctly.
    preamble = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n<?codewarrior exportversion="1.0.1" ideversion="5.0" ?>\n'
    xml = E.tostring(root, encoding="unicode", short_empty_elements=False)
    return (preamble + xml).replace("\n", "\r").encode()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mactls", required=True, type=Path, help="Pinned macTLS Git checkout")
    p.add_argument("--sdk", required=True, type=Path, help="Local REALbasic 5.5.5 Plugins SDK root")
    p.add_argument("--template", required=True, type=Path, help="Local vendor Classic SDK project export")
    p.add_argument("--out", required=True, type=Path, help="New private build directory, outside source tree")
    a = p.parse_args()
    upstream = a.mactls.resolve()
    out = a.out.resolve()
    if out.exists() or out.is_relative_to(ROOT):
        p.error("Output must not exist and must be outside this source candidate")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(upstream), *args], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain", "--untracked-files=no"):
        p.error("macTLS must be clean at the exact pinned revision")
    inputs = {}

    def add(src, rel):
        if rel in inputs:
            raise ValueError(f"duplicate output: {rel}")
        b = src.read_bytes()
        inputs[rel] = b

    for f in OWN:
        add(ROOT / "src" / f, f)
    for f in ("rb_plugin.h", "REALplugin.h", "68kHeader.h", "CarbonHeaders.h",
              "RBCarbonHeaders.h", "LinuxHeader.h", "WinHeader++.h", "winheader.h"):
        add(a.sdk / "Includes" / f, "Includes/" + f)
    add(a.sdk / "Glue Code" / "PluginMain.cpp", "Glue Code/PluginMain.cpp")

    for sub in ("bearssl/inc", "os9"):
        for src in sorted((upstream / sub).glob("*.h")):
            rel = "Headers/" + src.name
            if rel in inputs:
                if inputs[rel] != src.read_bytes():
                    raise ValueError(f"non-identical header collision: {rel}")
                continue
            add(src, rel)
    sources = []
    raw = tomllib.loads((upstream / "os9/macmake.toml").read_text())
    for entry in raw["target"][0]["sources"]:
        src = (upstream / "os9" / entry).resolve()
        if src.name == "ostls_ot_stubs.c":
            continue
        if not src.is_relative_to(upstream) or src.suffix != ".c":
            raise ValueError(f"unexpected source: {entry}")
        add(src, "Sources/" + src.name)
        sources.append(src.name)
    # The release-facing candidate never negotiates legacy SSL or TLS.
    # Apply only to the exact pinned async source that the BASIC wrapper uses.
    tls_input = "Sources/ostls_async.c"
    pinned = inputs[tls_input]
    if hashlib.sha256(pinned).hexdigest() != "43b0b2bfc6c1aa3d6bf5a475fe0bf835c2c1a6a99bab6fcf822eb6ddba5a2401":
        raise ValueError("Unexpected pinned async source; cannot enforce protocol floor")
    init = (b"    br_ssl_client_init_full(&conn->sc, &conn->xc,\n"
            b"                            anchors, anchors_count);\n")
    floor = b"    br_ssl_engine_set_versions(&conn->sc.eng, BR_TLS12, BR_TLS12);\n"
    if pinned.count(init) != 1:
        raise ValueError("No unique BearSSL client initialization")
    inputs[tls_input] = pinned.replace(init, init + floor, 1)
    if len(sources) != 127 or "ssl_engine_cw8.c" not in sources or "ssl_engine.c" in sources:
        raise ValueError("Unexpected pinned source list")
    files = [(f, "Text") for f in
             ["PluginMain.cpp", "HTTPSPlugin.cpp", "NativeBridge.c", "https_adapter.c"] + sources]
    files += [(f, "Library") for f in LIBS]
    inputs[TARGET + ".xml"] = make_xml(a.template, files)
    for f in ("LICENSE", "THIRD_PARTY_NOTICES.md", "bearssl/LICENSE.txt"):
        add(upstream / f, "dependency-notices/" + f)
    out.mkdir()
    for rel, b in inputs.items():
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b)
    (out / "BUILD-MANIFEST.json").write_text(json.dumps({
        "macTLS": PIN, "BearSSL_upstream": BEAR, "translation_units": 131,
        "link_inputs": files,
        "async_BearSSL_min_max": "TLS1.2",
        "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(inputs.items())},
    }, indent=2) + "\n")
    print(f"Prepared LOCAL kit: {out}; {len(files)} link inputs; do not redistribute it")


if __name__ == "__main__":
    main()
