/* JNI bridge between ie.klatt.pyloros.NativeApi and libpyloros ABI 1.0.
 *
 * Rules (docs/c-abi.md in the core repository):
 *  - JNI_OnLoad checks the ABI major and minor before registering any native
 *    method; a mismatch makes System.load fail, so no other entry point is
 *    reachable.
 *  - Inputs are copied out of the JVM with Get<Type>ArrayRegion; no critical
 *    region is held, and no call into the JVM is made from native threads.
 *  - Tokens cross as positive jlong values. A native token above INT64_MAX is
 *    released at once and reported as PYLOROS_E_INTERNAL, so managed code
 *    never holds a value it cannot represent.
 *  - Methods are bound with RegisterNatives; JNI_OnLoad is the only symbol
 *    this library needs to export.
 */
#include <jni.h>
#include <pyloros/pyloros.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef PYLOROS_JNI_CLASS
# define PYLOROS_JNI_CLASS "ie/klatt/pyloros/NativeApi"
#endif

#define REQUIRED_ABI PYLOROS_ABI_V1_0

static void clear_free(void *p, size_t n)
{
    if (p == NULL)
        return;
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--)
        *v++ = 0;
    free(p);
}

static int to_token(jlong value, uintptr_t *out)
{
    if (value <= 0)
        return 0;
    *out = (uintptr_t)value;
    return 1;
}

static int store_long(JNIEnv *env, jlongArray out, jlong value)
{
    if (out == NULL || (*env)->GetArrayLength(env, out) < 1)
        return 0;
    (*env)->SetLongArrayRegion(env, out, 0, 1, &value);
    return !(*env)->ExceptionCheck(env);
}

/* Copies a Java byte[] into a fresh heap buffer. Returns 0 on failure. */
static int copy_bytes(JNIEnv *env, jbyteArray src, uint8_t **data, uint32_t *size, uint32_t max)
{
    *data = NULL;
    *size = 0;
    if (src == NULL)
        return 0;
    jsize n = (*env)->GetArrayLength(env, src);
    if (n <= 0 || (uint32_t)n > max)
        return 0;
    uint8_t *buf = (uint8_t *)malloc((size_t)n);
    if (buf == NULL)
        return 0;
    (*env)->GetByteArrayRegion(env, src, 0, n, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return 0;
    }
    *data = buf;
    *size = (uint32_t)n;
    return 1;
}

static jint JNICALL j_abi_version(JNIEnv *env, jclass cls)
{
    (void)env;
    (void)cls;
    return (jint)pyloros_abi_version();
}

static jint JNICALL j_client_open(JNIEnv *env, jclass cls, jbyteArray path, jlongArray out)
{
    (void)cls;
    if (!store_long(env, out, 0))
        return PYLOROS_E_ARGUMENT;
    uint8_t *p = NULL;
    uint32_t n = 0;
    if (!copy_bytes(env, path, &p, &n, 4096))
        return PYLOROS_E_ARGUMENT;
    pyloros_client_t client = 0;
    pyloros_rc_t rc = pyloros_client_open_remote(p, n, &client);
    clear_free(p, n);
    if (rc != PYLOROS_OK)
        return rc;
    if (client == 0 || client > (uintptr_t)INT64_MAX) {
        pyloros_client_release(client);
        return PYLOROS_E_INTERNAL;
    }
    store_long(env, out, (jlong)client);
    return PYLOROS_OK;
}

static jint JNICALL j_attempt_start(JNIEnv *env, jclass cls, jlong client, jint timeout_ms,
                                    jbyteArray account, jintArray profiles, jobjectArray pems,
                                    jint allowed, jlongArray out)
{
    (void)cls;
    if (!store_long(env, out, 0))
        return PYLOROS_E_ARGUMENT;
    uintptr_t c;
    if (!to_token(client, &c))
        return PYLOROS_E_HANDLE;
    if (profiles == NULL || pems == NULL)
        return PYLOROS_E_KEY;
    jsize count = (*env)->GetArrayLength(env, profiles);
    if (count <= 0 || count > 16 || (*env)->GetArrayLength(env, pems) != count)
        return PYLOROS_E_KEY;

    pyloros_rc_t rc = PYLOROS_E_ARGUMENT;
    uint8_t *acct = NULL;
    uint32_t acct_size = 0;
    jint prof[16];
    pyloros_key_v1 keys[16];
    uint8_t *pem_data[16] = {0};
    memset(keys, 0, sizeof keys);

    if (!copy_bytes(env, account, &acct, &acct_size, 256))
        goto done;
    (*env)->GetIntArrayRegion(env, profiles, 0, count, prof);
    if ((*env)->ExceptionCheck(env))
        goto done;
    for (jsize i = 0; i < count; ++i) {
        jbyteArray pem = (jbyteArray)(*env)->GetObjectArrayElement(env, pems, i);
        uint32_t size = 0;
        int ok = copy_bytes(env, pem, &pem_data[i], &size, 16384);
        if (pem != NULL)
            (*env)->DeleteLocalRef(env, pem);
        if (!ok) {
            rc = PYLOROS_E_KEY;
            goto done;
        }
        keys[i].profile = (uint32_t)prof[i];
        keys[i].public_key_pem.data = pem_data[i];
        keys[i].public_key_pem.size = size;
    }

    pyloros_start_v1 in;
    memset(&in, 0, sizeof in);
    in.struct_size = (uint32_t)sizeof in;
    in.timeout_ms = (uint32_t)timeout_ms;
    in.account_utf8.data = acct;
    in.account_utf8.size = acct_size;
    in.keys = keys;
    in.key_count = (uint32_t)count;
    in.allowed_profiles = (uint32_t)allowed;

    pyloros_attempt_t attempt = 0;
    rc = pyloros_attempt_start(c, &in, &attempt);
    if (rc == PYLOROS_OK) {
        if (attempt == 0 || attempt > (uintptr_t)INT64_MAX) {
            pyloros_attempt_release(attempt);
            rc = PYLOROS_E_INTERNAL;
        } else {
            store_long(env, out, (jlong)attempt);
        }
    }

done:
    clear_free(acct, acct_size);
    for (jsize i = 0; i < count; ++i)
        free(pem_data[i]);
    return rc;
}

static jint JNICALL j_attempt_poll(JNIEnv *env, jclass cls, jlong attempt, jintArray out)
{
    (void)cls;
    uintptr_t a;
    if (out == NULL || (*env)->GetArrayLength(env, out) < 4)
        return PYLOROS_E_ARGUMENT;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    pyloros_result_v1 r;
    memset(&r, 0, sizeof r);
    r.struct_size = (uint32_t)sizeof r;
    pyloros_rc_t rc = pyloros_attempt_poll(a, &r);
    if (rc != PYLOROS_OK)
        return rc;
    jint v[4] = {(jint)r.state, (jint)r.key_index, (jint)r.profile, (jint)r.flags};
    (*env)->SetIntArrayRegion(env, out, 0, 4, v);
    return PYLOROS_OK;
}

static jint JNICALL j_attempt_get_prompt(JNIEnv *env, jclass cls, jlong attempt, jlongArray ids,
                                         jintArray sizes, jbyteArray dns, jbyteArray code)
{
    (void)cls;
    uintptr_t a;
    if (ids == NULL || sizes == NULL || dns == NULL || code == NULL ||
        (*env)->GetArrayLength(env, ids) < 2 || (*env)->GetArrayLength(env, sizes) < 2 ||
        (*env)->GetArrayLength(env, dns) < 256 || (*env)->GetArrayLength(env, code) < 12)
        return PYLOROS_E_ARGUMENT;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    pyloros_prompt_v1 p;
    memset(&p, 0, sizeof p);
    p.struct_size = (uint32_t)sizeof p;
    pyloros_rc_t rc = pyloros_attempt_get_prompt(a, &p);
    if (rc != PYLOROS_OK)
        return rc;
    /* Check declared lengths against the fixed buffers before copying anything. */
    if (p.host_size > sizeof p.server_dns || p.code_size > sizeof p.comparison_code)
        return PYLOROS_E_INTERNAL;
    jlong idv[2] = {(jlong)p.prompt_id, (jlong)p.remaining_ms};
    jint szv[2] = {(jint)p.host_size, (jint)p.code_size};
    (*env)->SetLongArrayRegion(env, ids, 0, 2, idv);
    (*env)->SetIntArrayRegion(env, sizes, 0, 2, szv);
    (*env)->SetByteArrayRegion(env, dns, 0, 256, (const jbyte *)p.server_dns);
    (*env)->SetByteArrayRegion(env, code, 0, 12, (const jbyte *)p.comparison_code);
    return PYLOROS_OK;
}

static jint JNICALL j_attempt_ack(JNIEnv *env, jclass cls, jlong attempt, jlong prompt_id)
{
    (void)env;
    (void)cls;
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return pyloros_attempt_ack_prompt(a, (uint64_t)prompt_id);
}

static jint JNICALL j_attempt_cancel(JNIEnv *env, jclass cls, jlong attempt)
{
    (void)env;
    (void)cls;
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return pyloros_attempt_cancel(a);
}

static jint JNICALL j_attempt_release(JNIEnv *env, jclass cls, jlong attempt)
{
    (void)env;
    (void)cls;
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return pyloros_attempt_release(a);
}

static jint JNICALL j_client_close(JNIEnv *env, jclass cls, jlong client, jint max_wait_ms)
{
    (void)env;
    (void)cls;
    uintptr_t c;
    if (!to_token(client, &c))
        return PYLOROS_E_HANDLE;
    if (max_wait_ms < 0)
        return PYLOROS_E_ARGUMENT;
    return pyloros_client_close(c, (uint32_t)max_wait_ms);
}

static jint JNICALL j_client_release(JNIEnv *env, jclass cls, jlong client)
{
    (void)env;
    (void)cls;
    uintptr_t c;
    if (!to_token(client, &c))
        return PYLOROS_E_HANDLE;
    return pyloros_client_release(c);
}

/* JNI specifies void * for fnPtr. Limit the function pointer conversion
 * extension to this registration table and keep strict C11 checks elsewhere. */
#if defined(__GNUC__)
__extension__
#endif
static const JNINativeMethod methods[] = {
    {"abiVersion", "()I", (void *)j_abi_version},
    {"clientOpen", "([B[J)I", (void *)j_client_open},
    {"attemptStart", "(JI[B[I[[BI[J)I", (void *)j_attempt_start},
    {"attemptPoll", "(J[I)I", (void *)j_attempt_poll},
    {"attemptGetPrompt", "(J[J[I[B[B)I", (void *)j_attempt_get_prompt},
    {"attemptAck", "(JJ)I", (void *)j_attempt_ack},
    {"attemptCancel", "(J)I", (void *)j_attempt_cancel},
    {"attemptRelease", "(J)I", (void *)j_attempt_release},
    {"clientClose", "(JI)I", (void *)j_client_close},
    {"clientRelease", "(J)I", (void *)j_client_release},
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    uint32_t v = pyloros_abi_version();
    if ((v >> 16) != (REQUIRED_ABI >> 16) || v < REQUIRED_ABI)
        return JNI_ERR;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_8) != JNI_OK)
        return JNI_ERR;
    jclass cls = (*env)->FindClass(env, PYLOROS_JNI_CLASS);
    if (cls == NULL)
        return JNI_ERR;
    jint rc = (*env)->RegisterNatives(env, cls, methods,
                                      (jint)(sizeof methods / sizeof methods[0]));
    (*env)->DeleteLocalRef(env, cls);
    return rc == 0 ? JNI_VERSION_1_8 : JNI_ERR;
}
