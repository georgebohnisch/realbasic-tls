#!/usr/bin/env python3
"""Stage a paired-only discard parser onto one exact strict donor overlay."""
import argparse
import hashlib
from pathlib import Path
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
STRICT = HERE.parent / "raw-tls" / "strict" / "prepare_strict_mactls.py"
BASE_STRICT_SHA256 = "f8881422db0530984a81fa6f57189578fe3846f5d5d70725167826739bbac6a7"
HEADER = '#include "ostls_async.h"'
FAIL_CLOSED = """    /* Never cache tickets. Fail closed on unsupported KeyUpdate or
     * another post-handshake message rather than retain stale keys. */
    if(inner==TLS13_CT_HANDSHAKE){
        ostls_fail(conn,(OSErr)kOSTLSAsync_BearSSLError,noErr,BR_ERR_UNEXPECTED);
        *best_event=kOSTLSEventFailed;
        return 1;
    }
"""
DISCARD = """    /* This branch occurs only after application-key record AEAD succeeds.
     * Validate complete ticket framing and burn the plaintext in place.
     * No PSK, key, ticket or extension is retained or applied. */
    if(inner==TLS13_CT_HANDSHAKE){
        int complete=0;
        if(plen<=sizeof(conn->hs13->plain_buf)){
            complete=conn->tls13_mode==kT13Mode_Open&&conn->handshake_done&&
                !conn->resumed&&RBTLS_TicketsDiscardable(conn->hs13->plain_buf,plen);
            RBTLS_StrictWipe(conn->hs13->plain_buf,plen);
        }
        if(!complete){
            ostls_fail(conn,(OSErr)kOSTLSAsync_BearSSLError,noErr,BR_ERR_UNEXPECTED);
            *best_event=kOSTLSEventFailed;
        }
        return 1;
    }
"""


def stage(source, output):
    if output.exists() or output.is_symlink():
        raise ValueError("Staging output must not already exist.")
    with tempfile.TemporaryDirectory(prefix="paired-tickets-", dir=output.parent) as tmp:
        work = Path(tmp) / "verified"
        runpy.run_path(str(STRICT))["stage"](source, work)
        p = work / "ostls_async.c"
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != BASE_STRICT_SHA256:
            raise ValueError("Not the exact reviewed strict overlay; re-audit required.")
        text = data.decode("utf-8")
        if text.count(HEADER) != 1 or text.count(FAIL_CLOSED) != 1:
            raise ValueError("Unexpected strict integration markers.")
        source_guard = HEADER + """
#ifndef REALBASIC_TLS_EXPERIMENTAL_PAIRED
#error The ticket discard overlay is only for the paired target.
#endif
#include "rbtls_ticket_discard.h"
"""
        p.write_bytes(text.replace(HEADER, source_guard, 1)
                      .replace(FAIL_CLOSED, DISCARD, 1).encode("utf-8"))
        for name in ("rbtls_ticket_discard.c", "rbtls_ticket_discard.h"):
            (work / name).write_bytes((HERE / name).read_bytes())
        work.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_os9", type=Path)
    parser.add_argument("new_output_directory", type=Path)
    args = parser.parse_args()
    try:
        stage(args.source_os9, args.new_output_directory)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")
