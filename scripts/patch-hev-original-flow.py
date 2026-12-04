#!/usr/bin/env python3
"""Apply IKAR's small, pinned Hev 2.20.0 original-flow callback patch."""
from pathlib import Path

SRC = Path("/tmp/ikar-hev-src")
REPLACEMENTS = {
    "src/hev-jni.c": [
        ('#include <jni.h>\n#include <pthread.h>\n#include <stdatomic.h>\n',
         '#include <jni.h>\n#include <pthread.h>\n#include <stdatomic.h>\n#include <lwip/ip_addr.h>\n'),
        ('static pthread_key_t current_jni_env;\n',
         'static pthread_key_t current_jni_env;\nstatic jclass flow_callback_class;\nstatic jmethodID flow_callback_method;\n'),
        ('static jlongArray native_get_stats (JNIEnv *env, jobject thiz);\n',
         '''static jlongArray native_get_stats (JNIEnv *env, jobject thiz);

/* Synchronously consult IKAR while the original lwIP tuple still exists. */
int
hev_jni_check_flow (int protocol, const ip_addr_t *source, u16_t source_port,
                    const ip_addr_t *destination, u16_t destination_port)
{
    JNIEnv *env = NULL;
    jint state;
    char source_text[IPADDR_STRLEN_MAX];
    char destination_text[IPADDR_STRLEN_MAX];
    jstring source_string = NULL;
    jstring destination_string = NULL;
    jint decision = 0;

    if (!java_vm || !flow_callback_class || !flow_callback_method ||
        !ipaddr_ntoa_r (source, source_text, sizeof (source_text)) ||
        !ipaddr_ntoa_r (destination, destination_text, sizeof (destination_text)))
        return 0;

    state = (*java_vm)->GetEnv (java_vm, (void **)&env, JNI_VERSION_1_4);
    if (state == JNI_EDETACHED) {
        if ((*java_vm)->AttachCurrentThread (java_vm, &env, NULL) != JNI_OK)
            return 0;
        if (pthread_setspecific (current_jni_env, env) != 0) {
            (*java_vm)->DetachCurrentThread (java_vm);
            return 0;
        }
    } else if (state != JNI_OK) {
        return 0;
    }

    source_string = (*env)->NewStringUTF (env, source_text);
    destination_string = (*env)->NewStringUTF (env, destination_text);
    if (source_string && destination_string) {
        decision = (*env)->CallStaticIntMethod (env, flow_callback_class,
                                                 flow_callback_method, protocol,
                                                 source_string, (jint)source_port,
                                                 destination_string,
                                                 (jint)destination_port);
    }
    if ((*env)->ExceptionCheck (env)) {
        (*env)->ExceptionClear (env);
        decision = 0; /* JNI/policy failure: fail closed. */
    }
    if (source_string)
        (*env)->DeleteLocalRef (env, source_string);
    if (destination_string)
        (*env)->DeleteLocalRef (env, destination_string);

    return decision == 1;
}
'''),
        ('    res = (*env)->RegisterNatives (env, klass, native_methods,\n'
         '                                   N_ELEMENTS (native_methods));\n'
         '    (*env)->DeleteLocalRef (env, klass);\n'
         '    if (res < 0)\n'
         '        return JNI_ERR;\n',
         '''    res = (*env)->RegisterNatives (env, klass, native_methods,
                                   N_ELEMENTS (native_methods));
    (*env)->DeleteLocalRef (env, klass);
    if (res < 0)
        return JNI_ERR;

    klass = (*env)->FindClass (env, "com/ikar/assistant/security/HevNativeFlowCallback");
    if (!klass)
        return JNI_ERR;
    flow_callback_class = (*env)->NewGlobalRef (env, klass);
    (*env)->DeleteLocalRef (env, klass);
    if (!flow_callback_class)
        return JNI_ERR;
    flow_callback_method = (*env)->GetStaticMethodID (env, flow_callback_class,
        "onNativeFlow", "(ILjava/lang/String;ILjava/lang/String;I)I");
    if (!flow_callback_method)
        return JNI_ERR;
'''),
        ('\n#endif /* ANDROID */\n',
         '''
void
JNI_OnUnload (JavaVM *vm, void *reserved)
{
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv (vm, (void **)&env, JNI_VERSION_1_4) == JNI_OK &&
        flow_callback_class) {
        (*env)->DeleteGlobalRef (env, flow_callback_class);
        flow_callback_class = NULL;
        flow_callback_method = NULL;
    }
}

#endif /* ANDROID */
''')
    ],
    "src/hev-jni.h": [
        ('#define __HEV_JNI_H__\n',
         '#define __HEV_JNI_H__\n\n#ifdef ANDROID\n#include <lwip/ip_addr.h>\nint hev_jni_check_flow (int protocol, const ip_addr_t *source,\n                        u16_t source_port, const ip_addr_t *destination,\n                        u16_t destination_port);\n#endif\n')
    ],
    "src/hev-socks5-tunnel.c": [
        ('#include "hev-socks5-session-udp.h"\n',
         '#include "hev-socks5-session-udp.h"\n#ifdef ANDROID\n#include "hev-jni.h"\n#endif\n'),
        ('''    if (!READ_ONCE (run))
        return ERR_RST;

    /*
     * The task goes first: the session can't be destroyed here, its destructor
''',
         '''    if (!READ_ONCE (run))
        return ERR_RST;

#ifdef ANDROID
    /* Accepted lwIP PCB: remote is the app; local is the original target. */
    if (!hev_jni_check_flow (6, &pcb->remote_ip, pcb->remote_port,
                             &pcb->local_ip, pcb->local_port))
        return ERR_RST;
#endif

    /*
     * The task goes first: the session can't be destroyed here, its destructor
''')
    ],
    "src/hev-socks5-session-udp.h": [
        ('    int frames;\n    int addr;\n    int port;\n',
         '    int frames;\n    int addr;\n    int port;\n'
         '    int policy_checked;\n'
         '    int policy_allowed;\n')
    ],
    "src/hev-socks5-session-udp.c": [
        ('#include "hev-socks5-session-udp.h"\n',
         '#include "hev-socks5-session-udp.h"\n#ifdef ANDROID\n#include "hev-jni.h"\n#endif\n'),
        ('''    if (!p) {
        hev_socks5_session_terminate (HEV_SOCKS5_SESSION (self));
        return;
    }

    if (self->frames > UDP_POOL_SIZE) {
''',
         '''    if (!p) {
        hev_socks5_session_terminate (HEV_SOCKS5_SESSION (self));
        return;
    }

#ifdef ANDROID
    /* Resolve policy once per UDP flow, not once per datagram. */
    if (!self->policy_checked) {
        self->policy_checked = 1;
        /* lwIP callback addr/port is app source; PCB local endpoint is remote target. */
        self->policy_allowed = hev_jni_check_flow (17, addr, port,
                                                    &pcb->local_ip,
                                                    pcb->local_port);
    }
    if (!self->policy_allowed) {
        pbuf_free (p);
        return;
    }
#endif

    if (self->frames > UDP_POOL_SIZE) {
''')
    ]
}

for relative, replacements in REPLACEMENTS.items():
    path = SRC / relative
    content = path.read_text()
    for old, new in replacements:
        count = content.count(old)
        if count != 1:
            raise SystemExit(f"{relative}: expected one patch anchor, found {count}: {old[:100]!r}")
        content = content.replace(old, new, 1)
    path.write_text(content)

# Fail the native build if tuple orientation drifts from the pinned lwIP callback semantics.
tcp_source = (SRC / "src/hev-socks5-tunnel.c").read_text()
udp_source = (SRC / "src/hev-socks5-session-udp.c").read_text()
if "hev_jni_check_flow (6, &pcb->remote_ip, pcb->remote_port," not in tcp_source:
    raise SystemExit("TCP tuple validation failed: accepted PCB remote endpoint is the app source.")
if "hev_jni_check_flow (17, addr, port," not in udp_source:
    raise SystemExit("UDP tuple validation failed: lwIP callback addr/port is the app source.")
if "&pcb->local_ip,\n                                                    pcb->local_port);" not in udp_source:
    raise SystemExit("UDP tuple validation failed: PCB local endpoint is the original remote target.")

print("Applied and validated IKAR original-flow callback patch to pinned Hev 2.20.0.")
