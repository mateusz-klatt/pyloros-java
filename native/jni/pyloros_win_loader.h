/* Windows dynamic loader for pyloros.dll inside pyloros_jni.dll.
 *
 * On Windows, pyloros_jni.dll does not statically import pyloros.dll so that
 * /DEPENDENTLOADFLAG:0x800 restricts all static imports to System32. After
 * Java loads pyloros_jni.dll, NativeLibraries invokes NativeApi.loadCore once
 * to verify the bridge's own raw ACL/identity and then independently verify,
 * hash, load (LOAD_LIBRARY_SEARCH_SYSTEM32), identity-check, bind, and
 * ABI-check pyloros.dll from a held share-read handle.
 */
#ifndef PYLOROS_WIN_LOADER_H_INCLUDED
#define PYLOROS_WIN_LOADER_H_INCLUDED

#ifdef _WIN32

#include <pyloros/pyloros.h>
#include <stddef.h>
#include <stdint.h>

/* Return codes for pyloros_win_load_core / NativeApi.loadCore. */
#define PYLOROS_WIN_OK                0
#define PYLOROS_WIN_ERR_ARGUMENT     (-1)
#define PYLOROS_WIN_ERR_POISONED     (-2)
#define PYLOROS_WIN_ERR_ALREADY      (-3)
#define PYLOROS_WIN_ERR_PATH         (-4)
#define PYLOROS_WIN_ERR_OPEN         (-5)
#define PYLOROS_WIN_ERR_ACL          (-6)
#define PYLOROS_WIN_ERR_DIGEST       (-7)
#define PYLOROS_WIN_ERR_LOAD         (-8)
#define PYLOROS_WIN_ERR_IDENTITY     (-9)
#define PYLOROS_WIN_ERR_SYMBOL      (-10)
#define PYLOROS_WIN_ERR_ABI         (-11)

typedef struct pyloros_api_table {
    uint32_t (PYLOROS_CALL *abi_version)(void);
    pyloros_rc_t (PYLOROS_CALL *client_open_remote)(
        const uint8_t *config_path_utf8, uint32_t path_size, pyloros_client_t *out_client);
    pyloros_rc_t (PYLOROS_CALL *attempt_start)(
        pyloros_client_t client, const pyloros_start_v1 *input, pyloros_attempt_t *out_attempt);
    pyloros_rc_t (PYLOROS_CALL *attempt_poll)(
        pyloros_attempt_t attempt, pyloros_result_v1 *out_result);
    pyloros_rc_t (PYLOROS_CALL *attempt_get_prompt)(
        pyloros_attempt_t attempt, pyloros_prompt_v1 *out_prompt);
    pyloros_rc_t (PYLOROS_CALL *attempt_ack_prompt)(
        pyloros_attempt_t attempt, uint64_t prompt_id);
    pyloros_rc_t (PYLOROS_CALL *attempt_cancel)(pyloros_attempt_t attempt);
    pyloros_rc_t (PYLOROS_CALL *attempt_release)(pyloros_attempt_t attempt);
    pyloros_rc_t (PYLOROS_CALL *client_close)(pyloros_client_t client, uint32_t max_wait_ms);
    pyloros_rc_t (PYLOROS_CALL *client_release)(pyloros_client_t client);
} pyloros_api_table;

/* Returns the bound API table once loadCore succeeds, or NULL before/after failure. */
const pyloros_api_table *pyloros_win_get_api(void);

/* Performs bridge raw-ACL + identity detection and core prevention + load + bind.
 * Any failure permanently poisons this bridge instance for the lifetime of the JVM. */
int pyloros_win_load_core(const wchar_t *bridge_path,
                          const wchar_t *core_path,
                          const uint8_t core_sha256[32]);

#endif /* _WIN32 */
#endif /* PYLOROS_WIN_LOADER_H_INCLUDED */
