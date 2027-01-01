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
 *  - On POSIX the system looks for libpyloros by name. JNI_OnLoad accepts only
 *    the file next to this bridge, because Java checked the digest of that one.
 */
#ifndef _WIN32
# define _GNU_SOURCE /* dladdr, RTLD_NOLOAD */
#endif
#include <jni.h>
#include <pyloros/pyloros.h>
#ifdef _WIN32
# include "pyloros_win_loader.h"
#else
# include <dlfcn.h>
# include <libgen.h>
# include <limits.h>
# include <stdio.h>
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
# include <wchar.h>
#endif

#ifdef _WIN32
# define PYLOROS_REQUIRE_API(api_var, err_ret)                       \
     const pyloros_api_table *(api_var) = pyloros_win_get_api();     \
     if ((api_var) == NULL)                                          \
         return (err_ret)
# define PYLOROS_FN(api_var, name) ((api_var)->name)
#else
# define PYLOROS_REQUIRE_API(api_var, err_ret) ((void)0)
# define PYLOROS_FN(api_var, name) pyloros_##name
#endif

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
    /* GCOVR_EXCL_START: a test cannot make malloc fail. */
    if (buf == NULL)
        return 0;
    /* GCOVR_EXCL_STOP */
    (*env)->GetByteArrayRegion(env, src, 0, n, (jbyte *)buf);
    /* GCOVR_EXCL_START: the range is inside the array, so the JVM does not refuse it. */
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return 0;
    }
    /* GCOVR_EXCL_STOP */
    *data = buf;
    *size = (uint32_t)n;
    return 1;
}

static jint JNICALL j_abi_version(JNIEnv *env, jclass cls)
{
    (void)env;
    (void)cls;
    PYLOROS_REQUIRE_API(api, 0);
    return (jint)PYLOROS_FN(api, abi_version)();
}

static jint JNICALL j_client_open(JNIEnv *env, jclass cls, jbyteArray path, jlongArray out)
{
    (void)cls;
    if (!store_long(env, out, 0))
        return PYLOROS_E_ARGUMENT;
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uint8_t *p = NULL;
    uint32_t n = 0;
    if (!copy_bytes(env, path, &p, &n, 4096))
        return PYLOROS_E_ARGUMENT;
    pyloros_client_t client = 0;
    pyloros_rc_t rc = PYLOROS_FN(api, client_open_remote)(p, n, &client);
    clear_free(p, n);
    if (rc != PYLOROS_OK)
        return rc;
    if (client == 0 || client > (uintptr_t)INT64_MAX) {
        PYLOROS_FN(api, client_release)(client);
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
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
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
    /* GCOVR_EXCL_START: the range is inside the array, so the JVM does not refuse it. */
    if ((*env)->ExceptionCheck(env))
        goto done;
    /* GCOVR_EXCL_STOP */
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
    rc = PYLOROS_FN(api, attempt_start)(c, &in, &attempt);
    if (rc == PYLOROS_OK) {
        if (attempt == 0 || attempt > (uintptr_t)INT64_MAX) {
            PYLOROS_FN(api, attempt_release)(attempt);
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
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t a;
    if (out == NULL || (*env)->GetArrayLength(env, out) < 4)
        return PYLOROS_E_ARGUMENT;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    pyloros_result_v1 r;
    memset(&r, 0, sizeof r);
    r.struct_size = (uint32_t)sizeof r;
    pyloros_rc_t rc = PYLOROS_FN(api, attempt_poll)(a, &r);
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
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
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
    pyloros_rc_t rc = PYLOROS_FN(api, attempt_get_prompt)(a, &p);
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
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return PYLOROS_FN(api, attempt_ack_prompt)(a, (uint64_t)prompt_id);
}

static jint JNICALL j_attempt_cancel(JNIEnv *env, jclass cls, jlong attempt)
{
    (void)env;
    (void)cls;
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return PYLOROS_FN(api, attempt_cancel)(a);
}

static jint JNICALL j_attempt_release(JNIEnv *env, jclass cls, jlong attempt)
{
    (void)env;
    (void)cls;
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t a;
    if (!to_token(attempt, &a))
        return PYLOROS_E_HANDLE;
    return PYLOROS_FN(api, attempt_release)(a);
}

static jint JNICALL j_client_close(JNIEnv *env, jclass cls, jlong client, jint max_wait_ms)
{
    (void)env;
    (void)cls;
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t c;
    if (!to_token(client, &c))
        return PYLOROS_E_HANDLE;
    if (max_wait_ms < 0)
        return PYLOROS_E_ARGUMENT;
    return PYLOROS_FN(api, client_close)(c, (uint32_t)max_wait_ms);
}

static jint JNICALL j_client_release(JNIEnv *env, jclass cls, jlong client)
{
    (void)env;
    (void)cls;
    PYLOROS_REQUIRE_API(api, PYLOROS_E_INTERNAL);
    uintptr_t c;
    if (!to_token(client, &c))
        return PYLOROS_E_HANDLE;
    return PYLOROS_FN(api, client_release)(c);
}

#ifdef _WIN32
static wchar_t *copy_jstring_wide(JNIEnv *env, jstring src)
{
    if (src == NULL)
        return NULL;
    jsize len = (*env)->GetStringLength(env, src);
    if (len <= 0 || len > 4096)
        return NULL;
    _Static_assert(sizeof(wchar_t) == sizeof(jchar), "Windows wchar_t must match jchar");
    wchar_t *buf = (wchar_t *)malloc(((size_t)len + 1u) * sizeof(wchar_t));
    if (buf == NULL)
        return NULL;
    (*env)->GetStringRegion(env, src, 0, len, (jchar *)buf);
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return NULL;
    }
    for (jsize i = 0; i < len; ++i) {
        if (buf[i] == L'\0') {
            free(buf);
            return NULL;
        }
    }
    buf[len] = L'\0';
    return buf;
}

static jint JNICALL j_load_core(JNIEnv *env, jclass cls, jstring bridge_path,
                                jstring core_path, jbyteArray core_sha256)
{
    (void)cls;
    wchar_t *bridge_w = copy_jstring_wide(env, bridge_path);
    wchar_t *core_w = copy_jstring_wide(env, core_path);
    uint8_t *sha = NULL;
    uint32_t sha_len = 0;
    int rc;

    if (bridge_w != NULL && core_w != NULL &&
        copy_bytes(env, core_sha256, &sha, &sha_len, 32u) && sha_len == 32u) {
        rc = pyloros_win_load_core(bridge_w, core_w, sha);
    } else {
        /* Invalid arguments after bridge load still poison this bridge instance. */
        rc = pyloros_win_load_core(NULL, NULL, NULL);
    }

    clear_free(sha, sha_len);
    free(core_w);
    free(bridge_w);
    return (jint)rc;
}
#endif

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
#ifdef _WIN32
    {"loadCore", "(Ljava/lang/String;Ljava/lang/String;[B)I", (void *)j_load_core},
#endif
};

#ifndef _WIN32
# ifdef __APPLE__
#  define LIBRARY_FILE "libpyloros.dylib"
# else
#  define LIBRARY_FILE "libpyloros.so"
# endif

/* If the process has already loaded another libpyloros, the system gives the bridge that one.
 * It looks up all functions together when it loads the bridge (-z now on Linux), so one is enough.
 * This does not notice a foreign library that has other functions of libpyloros, but not this one. */
static int library_is_next_to_bridge(void)
{
    uint32_t (*function)(void) = pyloros_abi_version;
    const void *used;
    _Static_assert(sizeof used == sizeof function, "function pointers must fit");
    memcpy(&used, &function, sizeof used);

    Dl_info bridge;
    char bridge_path[PATH_MAX] = "";
    if (dladdr(methods, &bridge) != 0) /* GCOVR_EXCL_BR_LINE: the table is always inside this bridge. */
        snprintf(bridge_path, sizeof bridge_path, "%s", bridge.dli_fname);
    char path[sizeof bridge_path + sizeof LIBRARY_FILE];
    snprintf(path, sizeof path, "%s/" LIBRARY_FILE, dirname(bridge_path));

    /* RTLD_NOLOAD only finds a library that is loaded already. Java has just loaded this one. */
    void *checked = dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
    int same = checked != NULL && dlsym(checked, "pyloros_abi_version") == used;
    if (checked != NULL)
        dlclose(checked);
    return same;
}
#endif

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    /* GCOVR_EXCL_START: the JVM calls this on an attached thread, and Java 17 has JNI 1.8. */
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_8) != JNI_OK)
        return JNI_ERR;
    /* GCOVR_EXCL_STOP */
#ifndef _WIN32
    if (!library_is_next_to_bridge()) {
        jclass error = (*env)->FindClass(env, "java/lang/UnsatisfiedLinkError");
        if (error != NULL) /* GCOVR_EXCL_BR_LINE: every JVM has this class. */
            (*env)->ThrowNew(env, error, "the process does not use the " LIBRARY_FILE
                             " next to the bridge; it may have loaded another one before");
        return JNI_ERR;
    }
    uint32_t v = pyloros_abi_version();
    if (v < REQUIRED_ABI || (v >> 16) != (REQUIRED_ABI >> 16))
        return JNI_ERR;
#endif
    jclass cls = (*env)->FindClass(env, PYLOROS_JNI_CLASS);
    if (cls == NULL)
        return JNI_ERR;
    jint rc = (*env)->RegisterNatives(env, cls, methods,
                                      (jint)(sizeof methods / sizeof methods[0]));
    (*env)->DeleteLocalRef(env, cls);
    return rc == 0 ? JNI_VERSION_1_8 : JNI_ERR;
}
