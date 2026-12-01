#!/usr/bin/env python3
"""Stage exact pinned macTLS edits for private preflight; do not build or run."""
import argparse
import hashlib
import tempfile
from pathlib import Path

PIN = {
    "ostls_async.c": "43b0b2bfc6c1aa3d6bf5a475fe0bf835c2c1a6a99bab6fcf822eb6ddba5a2401",
    "ostls_async.h": "695a053c1d467de1f45e8fd6b4a9216c6b466595a1359b91708115de2c5633c4",
    "ostls_tls13_handshake.c": "39ca7ca4f4c9a56b82dafb088440408d39ae59a0db9aa06964baa4e276434fd8",
    "ostls_tls13_handshake.h": "d5c3b6d404b35869e1b92604d52742c1c2e282f842d81aa4b44f2e0aaa72066e",
}
HERE = Path(__file__).resolve().parent


def replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"Expected one guarded change: {old[:75]!r}")
    return source.replace(old, new, 1)


def span(source, start, end, new):
    if source.count(start) != 1:
        raise ValueError(f"Expected one guarded start: {start[:75]!r}")
    a = source.index(start)
    b = source.index(end, a + len(start))
    return source[:a] + new + source[b:]


def async_header(s):
    return replace(
        s,
        "OSErr OSTLS_Start(OSTLSConnection *conn);",
        """OSErr OSTLS_Start(OSTLSConnection *conn);

/* REALBasic TLS strict staging additions. Configure once before Start.
 * Seed callback returns 1 only after filling the full requested length
 * with fresh trusted random material from outside this code. The separate
 * build-time macEntropy candidate must supply no callback. */
#include "rbtls_strict_policy.h"
#define RBTLS_STRICT_STAGED 1
OSErr OSTLS_ConfigureStrict(OSTLSConnection *conn, int profile,
                            RBTLSFillSeed fill, void *context);
int OSTLS_CheckStrictOpen(OSTLSConnection *conn, int profile,
                          const char *verified_name);""",
    )


def async_source(s):
    s = span(s, "#include \"ostls_ticket_cache.h\"", "\n\n#include \"bearssl_ssl.h\"", "")
    s = span(s, "static OSStatus OTAsyncOpenEndpointInContext(", "static OSStatus OTBind(", """/* Host preflight shims. A host build cannot open the network. */
static EndpointRef OTOpenEndpointInContext(OTConfigurationRef c,unsigned long f,TEndpointInfo *i,OSStatus *rc,void *ctx)
{ (void)c;(void)f;(void)i;(void)ctx;*rc=-1;return NULL; }
static OSStatus OTInstallNotifier(EndpointRef e,OTNotifyUPP p,void *x)
{ (void)e;(void)p;(void)x;return -1; }
static void OTRemoveNotifier(EndpointRef e) { (void)e; }
""")
    s = span(s, "    case T_OPENCOMPLETE:\n", "    case T_BINDCOMPLETE:\n", "")
    s = span(s, "    case kConnectPhase_OpenInFlight:\n", "    case kConnectPhase_NeedsBind:\n", "")
    s = replace(s, "    /* ----- Lifecycle bookkeeping ----- */", """    int strict_profile;
    RBTLSFillSeed strict_fill;
    void *strict_context;
    unsigned char strict_seed[RBTLS_SEED_SIZE];
    int strict_seed_ready;

    /* ----- Lifecycle bookkeeping ----- */""")
    s = span(s, "    tls13_session_ticket offer_ticket_storage;", "    int           tls13_mode;", "")
    s = span(s, "    /* If we still have an OT endpoint, tear it down.", "    if (conn->hs13 != NULL) {", """    /* No async open completion can own this pointer. Remove further
     * notifications before close/cancellation and free at caller time. */
    if(conn->ep){
        OTRemoveNotifier(conn->ep);
        OTCloseProvider(conn->ep);
        conn->ep=NULL;
        conn->ep_open=false;
    }

""")
    s = replace(s, "    conn->disposed = true;", """    RBTLS_StrictWipe(conn->strict_seed,sizeof conn->strict_seed);
    conn->strict_seed_ready = 0;
    conn->disposed = true;""")
    s = replace(s, """OSErr
OSTLS_Start(OSTLSConnection *conn)""", """OSErr
OSTLS_ConfigureStrict(OSTLSConnection *conn,int profile,
                      RBTLSFillSeed fill,void *context)
{
    if(!conn||conn->disposed||conn->started||conn->state!=kOSTLSStateIdle||
       conn->strict_profile||
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
       fill||context||
#else
       !fill||
#endif
       (profile!=RBTLS_RAW&&profile!=RBTLS_HTTP11)||
       !RBTLS_StrictDNS(conn->server_name))
        return (OSErr)kOSTLSAsync_BadArgs;
    conn->strict_profile=profile;
    conn->strict_fill=fill;
    conn->strict_context=context;
    return noErr;
}

/* Only the initial local provider open is synchronous. There is no
 * asynchronous open callback holding a pointer after cancellation. DNS,
 * bind, connect and byte I/O continue in asynchronous nonblocking mode. */
static OSErr strict_open_endpoint(OSTLSConnection *conn)
{
    OTConfigurationRef cfg;
    OSStatus rc=noErr;
    if(!g_ostls_ot_context)return (OSErr)kOSTLSAsync_OTOpenFail;
    cfg=OTCreateConfiguration("tcp");
    if(!cfg||cfg==(OTConfigurationRef)-1L)
        return (OSErr)kOSTLSAsync_OTConfigFail;
    OTMemzero(&conn->ep_info,sizeof conn->ep_info);
    conn->ep=OTOpenEndpointInContext(cfg,0,&conn->ep_info,&rc,g_ostls_ot_context);
    if(rc!=noErr||!conn->ep){
        conn->ot_err=rc;
        if(conn->ep){OTCloseProvider(conn->ep);conn->ep=NULL;}
        return (OSErr)kOSTLSAsync_OTOpenFail;
    }
    if(!g_ostls_notifier_upp)
        g_ostls_notifier_upp=NewOTNotifyUPP(ostls_notifier);
    if(!g_ostls_notifier_upp)rc=-1;
    else rc=OTInstallNotifier(conn->ep,g_ostls_notifier_upp,conn);
    if(rc!=noErr){
        conn->ot_err=rc;
        OTCloseProvider(conn->ep);conn->ep=NULL;
        return (OSErr)kOSTLSAsync_OTNotifierFail;
    }
    rc=OTSetAsynchronous(conn->ep);
    if(rc==noErr)rc=OTSetNonBlocking(conn->ep);
    if(rc!=noErr){
        conn->ot_err=rc;
        OTRemoveNotifier(conn->ep);
        OTCloseProvider(conn->ep);conn->ep=NULL;
        return (OSErr)kOSTLSAsync_OTNotifierFail;
    }
    conn->ep_open=true;
    conn->state=kOSTLSStateConnecting;
    conn->connect_phase=kConnectPhase_NeedsBind;
    conn->start_ticks=(UInt32)TickCount();
    return noErr;
}

#ifndef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
static int strict_seed(OSTLSConnection *conn)
{
    conn->strict_seed_ready=RBTLS_StrictSeed(conn->strict_fill,
        conn->strict_context,conn->strict_seed);
    return conn->strict_seed_ready;
}
#endif

OSErr
OSTLS_Start(OSTLSConnection *conn)""")
    s = replace(s, """    OTConfigurationRef cfg;
    OSStatus oterr;
    OSErr time_err;
    UInt32 br_days;
    UInt32 br_seconds;
    OSTLSTimeDetails time_details;""", """    OSErr time_err;
    OSErr open_err;
    UInt32 br_days;
    UInt32 br_seconds;
    OSTLSTimeDetails time_details;""")
    s = span(s, """    cfg = OTCreateConfiguration("tcp");
    if (diag_this_connection)""", "    conn->started = true;", """#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
    if(conn->strict_profile!=RBTLS_RAW && conn->strict_profile!=RBTLS_HTTP11){
        conn->state=kOSTLSStateFailed;
        conn->os_err=(OSErr)kOSTLSAsync_BadArgs;
        return conn->os_err;
    }
#else
    if (!strict_seed(conn)) {
        conn->state=kOSTLSStateFailed;
        conn->os_err=(OSErr)kOSTLSAsync_EntropyFail;
        return conn->os_err;
    }
#endif
    open_err=strict_open_endpoint(conn);
    if(open_err!=noErr){
        RBTLS_StrictWipe(conn->strict_seed,sizeof conn->strict_seed);
        conn->strict_seed_ready=0;
        conn->state=kOSTLSStateFailed;conn->os_err=open_err;
        return open_err;
    }
""")
    s = span(s, "/* ---------- TLS session cache (fixes254)", "    const br_x509_trust_anchor *anchors;", """/* Strict profile setup. */
static OSTLSEvent
ostls_setup_bearssl(OSTLSConnection *conn)
{
    static const uint16_t suites[] = {0xCCA9,0xCCA8,0xC02B,0xC02F,BR_TLS_FALLBACK_SCSV};
""")
    s = replace(s, "    int entropy_err;\n\n", "")
    s = span(s, "    /* macTLS#196: ALPN extension for HTTP/1.1", "    br_ssl_engine_set_buffer(", """    br_ssl_engine_set_versions(&conn->sc.eng, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(&conn->sc.eng,suites,conn->tls13_disabled?5:4);
    if(conn->strict_profile==RBTLS_HTTP11){
        static const char *alpn_names[1]={"http/1.1"};
        br_ssl_engine_set_protocol_names(&conn->sc.eng,alpn_names,1);
    }

    br_x509_minimal_set_time(&conn->xc,br_days,br_seconds);
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
    /* The same Classic entropy source, TLS extraction tag, BearSSL engine
     * injection and once-per-process persistence as pinned macTLS. */
    if(OSTLS_InjectEntropy(&conn->sc.eng)!=0)
        return ostls_fail(conn,(OSErr)kOSTLSAsync_EntropyFail,noErr,0);
#else
    if(!conn->strict_seed_ready)
        return ostls_fail(conn,(OSErr)kOSTLSAsync_EntropyFail,noErr,0);
    br_ssl_engine_inject_entropy(&conn->sc.eng,conn->strict_seed,
                                 sizeof conn->strict_seed);
    RBTLS_StrictWipe(conn->strict_seed,sizeof conn->strict_seed);
    conn->strict_seed_ready=0;
#endif
    if(conn->sc.eng.rng_init_done!=2)
        return ostls_fail(conn,(OSErr)kOSTLSAsync_EntropyFail,noErr,0);

""")
    s = span(s, "            /* macTLS#2 E2: if we hold a live ticket", "            conn->tls13_mode = kT13Mode_Trying;", """            conn->hs13->strict_profile=conn->strict_profile;
""")
    s = span(s, "        /* TLS 1.2 path: offer a cached session", "        if (reset_ok == 0) {", """        int reset_ok=br_ssl_client_reset(&conn->sc,conn->server_name,0);
""")
    s = replace(s, """ostls_fallback_to_tls12(OSTLSConnection *conn)
{
    OTConfigurationRef cfg;
    OSStatus oterr;""", """ostls_fallback_to_tls12(OSTLSConnection *conn)
{
    OSErr rc;""")
    s = replace(s, '    OSTLS_LogLine("macTLS: server declined 1.3 -- reconnecting for TLS 1.2");', """#ifndef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
    if(!strict_seed(conn))
        return ostls_fail(conn,(OSErr)kOSTLSAsync_EntropyFail,noErr,0);
#endif
    OSTLS_LogLine("macTLS: server declined 1.3 -- reconnecting for TLS 1.2");""")
    s = replace(s, """        OTSndOrderlyDisconnect(conn->ep);
        OTCloseProvider(conn->ep);
        conn->ep = NULL;
        conn->ep_open = false;""", """        OTRemoveNotifier(conn->ep);
        OTCloseProvider(conn->ep);
        conn->ep=NULL;
        conn->ep_open=false;""")
    s = span(s, """    cfg = OTCreateConfiguration("tcp");
    if (cfg == NULL || cfg == (OTConfigurationRef)-1L) {""", "    return kOSTLSEventNone;\n}", """    rc=strict_open_endpoint(conn);
    if(rc!=noErr){
        RBTLS_StrictWipe(conn->strict_seed,sizeof conn->strict_seed);
        conn->strict_seed_ready=0;
        return ostls_fail(conn,rc,conn->ot_err,0);
    }
""")
    s = span(s, "    /* Post-handshake handshake record (NewSessionTicket / KeyUpdate).", "    /* anything else: ignore. */", """    /* Never cache tickets. Fail closed on unsupported KeyUpdate or
     * another post-handshake message rather than retain stale keys. */
    if(inner==TLS13_CT_HANDSHAKE){
        ostls_fail(conn,(OSErr)kOSTLSAsync_BearSSLError,noErr,BR_ERR_UNEXPECTED);
        *best_event=kOSTLSEventFailed;
        return 1;
    }
""")
    s = replace(
        s,
        "        if (conn->hs13->state == kTLS13_Complete &&\n            conn->hs13->msg_offset >= conn->hs13->msg_len) {",
        """        if (conn->hs13->state == kTLS13_Complete &&
            conn->hs13->msg_offset >= conn->hs13->msg_len) {
            if(conn->hs13->resumption_accepted||
               !RBTLS_StrictSuite(0x0304,conn->hs13->cipher_suite)){
                ostls_fail(conn,(OSErr)kOSTLSAsync_BearSSLError,noErr,BR_ERR_UNEXPECTED);
                *best_event=kOSTLSEventFailed;
                return 1;
            }""",
    )
    s = span(s, "        const br_ssl_session_parameters *sess;\n", "        event_bump(best_event, kOSTLSEventHandshakeDone);", """        const br_ssl_session_parameters *sess=&conn->sc.eng.session;
        if(!RBTLS_StrictSuite(sess->version,sess->cipher_suite)||
           !RBTLS_StrictALPN(conn->strict_profile,
               br_ssl_engine_get_selected_protocol(&conn->sc.eng))){
            ostls_fail(conn,(OSErr)kOSTLSAsync_BearSSLError,noErr,BR_ERR_UNEXPECTED);
            *best_event=kOSTLSEventFailed;
            return 1;
        }
        conn->handshake_done=true;
        conn->state=kOSTLSStateOpen;
        conn->cipher_suite=(UInt16)sess->cipher_suite;
""")
    s += """
int
OSTLS_CheckStrictOpen(OSTLSConnection *conn,int profile,const char *verified_name)
{
    return conn&&!conn->disposed&&conn->state==kOSTLSStateOpen&&
        conn->handshake_done&&conn->strict_profile==profile&&!conn->resumed&&
        verified_name&&!strcmp(conn->server_name,verified_name)&&
        RBTLS_StrictSuite(conn->tls13_mode==kT13Mode_Open?0x0304:0x0303,
                          conn->cipher_suite);
}
"""
    return s


def handshake_header(s):
    return replace(s, "    int                 is_tls13;", """    int                 strict_profile;
    int                 is_tls13;""")


def handshake_source(s):
    s = replace(s, '#include "ostls_entropy.h"', '#include "rbtls_strict_policy.h"')
    s = span(s, "    /* ── Extension: ALPN — type 16 ──", "    /*\n     * Backpatch lengths.", """    if(hs->strict_profile==RBTLS_HTTP11){
        if(pos+15>buf_size)return -1;
        put_u16(buf+pos,TLS13_EXT_ALPN);pos+=2;
        put_u16(buf+pos,11);pos+=2;
        put_u16(buf+pos,9);pos+=2;
        buf[pos++]=8;
        memcpy(buf+pos,"http/1.1",8);pos+=8;
    }else if(hs->strict_profile!=RBTLS_RAW)return -1;

    /* Do not offer PSK, session tickets or early data. */

""")
    s = span(s, "        case TLS13_EXT_PRE_SHARED_KEY:", "        default:", """        case TLS13_EXT_PRE_SHARED_KEY:
            hs->error=BR_ERR_UNEXPECTED;
            return kTLS13_Error;

""")
    s = replace(s, """        /* No extensions at all — this is a TLS 1.2 ServerHello */
        return kTLS13_Fallback12;""", """        if(!is_hrr&&RBTLS_StrictSuite(0x0303,cipher_suite)&&
           memcmp(random+24,"DOWNGRD\x01",8)!=0)
            return kTLS13_Fallback12;
        hs->error=BR_ERR_BAD_VERSION;
        return kTLS13_Error;""")
    s = replace(s, """    if (!found_supported_versions || negotiated_version == TLS12_VERSION) {
        return kTLS13_Fallback12;
    }""", """    if (!found_supported_versions || negotiated_version == TLS12_VERSION) {
        if(!is_hrr&&RBTLS_StrictSuite(0x0303,cipher_suite)&&
           memcmp(random+24,"DOWNGRD\x01",8)!=0)
            return kTLS13_Fallback12;
        hs->error=BR_ERR_BAD_VERSION;
        return kTLS13_Error;
    }""")
    s = replace(s, "if (tls13_key_len_for_suite(cipher_suite) == 0) {", "if (!RBTLS_StrictSuite(0x0304,cipher_suite)) {")
    s = span(s, "    if (record_type == TLS13_CT_ALERT) {", "    /* We expect a Handshake record", """    if(record_type==TLS13_CT_ALERT){
        hs->error=BR_ERR_UNEXPECTED;
        return kTLS13_Error;
    }

""")
    s = span(s, "    /* Validate length field */\n    body_len = get_u24(hs->msg_buf + 1);", "    /* Update transcript hash with the full handshake message */", """    body_len=get_u24(hs->msg_buf+1);
    if(4+body_len!=msg_len||
       !RBTLS_StrictEncryptedExtensions(hs->strict_profile,hs->msg_buf+4,body_len)){
        hs->error=BR_ERR_BAD_PARAM;
        return kTLS13_Error;
    }

""")
    s = span(s, "    if (eng->rng_init_done) {", "    br_hmac_drbg_init(&rng,", """    if(eng->rng_init_done!=2){
        hs->error=BR_ERR_BAD_STATE;
        return kTLS13_Error;
    }
    br_hmac_drbg_generate(&eng->rng,seed,sizeof(seed));

""")
    return s.replace('"DOWNGRD\x01"', '"DOWNGRD\\x01"')


TRANSFORM = {
    "ostls_async.c": async_source,
    "ostls_async.h": async_header,
    "ostls_tls13_handshake.c": handshake_source,
    "ostls_tls13_handshake.h": handshake_header,
}


def stage(source, output):
    if output.exists() or output.is_symlink() or output.resolve() == source.resolve():
        raise ValueError("Staging output must not already exist")
    original = {name: (source / name).read_bytes() for name in PIN}
    for name, data in original.items():
        if hashlib.sha256(data).hexdigest() != PIN[name]:
            raise ValueError(f"Not an exact unmodified pinned macTLS input: {name}")
    edited = {name: TRANSFORM[name](data.decode("utf-8")).encode("utf-8")
              for name, data in original.items()}
    for name in ("rbtls_strict_policy.h", "rbtls_strict_policy.c"):
        edited[name] = (HERE / name).read_bytes()
    with tempfile.TemporaryDirectory(prefix="strict-mactls-", dir=output.parent) as tmp:
        p = Path(tmp) / "verified"
        p.mkdir()
        for name, data in edited.items():
            (p / name).write_bytes(data)
        p.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_os9", type=Path)
    parser.add_argument("new_output_directory", type=Path)
    args = parser.parse_args()
    try:
        stage(args.source_os9, args.new_output_directory)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")
