/* Windows native loader for pyloros_jni.dll (see TODO.md # Windows loader).
 *
 * Security invariants:
 *  - Trusted accounts are checked strictly by SID, never by localized name:
 *    current process TokenUser, SYSTEM (S-1-5-18), Administrators (S-1-5-32-544),
 *    TrustedInstaller (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464),
 *    plus OWNER RIGHTS (S-1-3-4) in ACEs only after the object owner is verified trusted.
 *  - Raw DACL inspection via GetSecurityInfo fails closed on NULL DACL, unreadable
 *    security descriptor, untrusted owner, or any ACE type other than plain
 *    ACCESS_ALLOWED_ACE_TYPE / ACCESS_DENIED_ACE_TYPE.
 *  - GENERIC_* masks are mapped via MapGenericMask; INHERIT_ONLY_ACE entries are skipped
 *    for the object itself.
 *  - File mask (matches core #120 forbidden_other_public_mask):
 *      FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER
 *  - Immediate library directory mask:
 *      FILE_ADD_FILE | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER
 *  - Ancestor directory mask (up to volume root):
 *      DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER
 *  - Both DLLs must reside on a directly mounted local disk: GetDriveTypeW + first
 *    QueryDosDeviceW mapping (\Device\<volume> without subpath or \??\ subst alias),
 *    FileRemoteProtocolInfo refusal, and GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED |
 *    VOLUME_NAME_DOS) ordinal match on the bridge handle, core handle, and every ancestor
 *    directory handle up to the volume root, enforced before ACL, digest, and LoadLibraryExW.
 *  - pyloros.dll is opened with FILE_SHARE_READ only, verified (local final path + ACL +
 *    directory chain + SHA-256 via Windows CNG BCrypt) from that handle, confirmed not
 *    already loaded at that path via GetModuleHandleW before LoadLibraryExW with
 *    LOAD_LIBRARY_SEARCH_SYSTEM32, checked by FileIdInfo, bound via GetProcAddress from
 *    that exact HMODULE, ABI-checked, and its file handle is kept open for module life.
 *  - Any failure after the bridge is loaded permanently poisons this bridge instance.
 */
#ifndef _WIN32
# error "pyloros_win_loader.c is for Windows builds only"
#endif

#ifndef _WIN32_WINNT
# define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include "pyloros_win_loader.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
# define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif

#define PYLOROS_WIN_STATE_UNINIT   0L
#define PYLOROS_WIN_STATE_READY    1L
#define PYLOROS_WIN_STATE_POISONED 2L

#define PYLOROS_MAX_WIN_PATH_CHARS 32768u

#define FORBIDDEN_FILE_MASK \
    ((DWORD)(FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER))
#define FORBIDDEN_LIB_DIR_MASK \
    ((DWORD)(FILE_ADD_FILE | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER))
#define FORBIDDEN_PARENT_DIR_MASK \
    ((DWORD)(DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER))

static const wchar_t k_trusted_installer_sid_str[] =
    L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/* Static data address inside pyloros_jni.dll for GetModuleHandleExW(FROM_ADDRESS). */
static const int g_module_anchor = 0;

static SRWLOCK g_loader_lock = SRWLOCK_INIT;
static volatile LONG g_state = PYLOROS_WIN_STATE_UNINIT;
static pyloros_api_table g_api;
static HMODULE g_core_module = NULL;
static HANDLE g_core_handle = INVALID_HANDLE_VALUE;

typedef struct trusted_sids {
    uint8_t *token_user_buf;
    PSID user_sid;
    uint8_t system_sid[SECURITY_MAX_SID_SIZE];
    uint8_t admins_sid[SECURITY_MAX_SID_SIZE];
    uint8_t owner_rights_sid[SECURITY_MAX_SID_SIZE];
    PSID trusted_installer_sid;
} trusted_sids;

static void free_trusted_sids(trusted_sids *sids)
{
    if (sids == NULL)
        return;
    free(sids->token_user_buf);
    sids->token_user_buf = NULL;
    sids->user_sid = NULL;
    if (sids->trusted_installer_sid != NULL) {
        (void)LocalFree(sids->trusted_installer_sid);
        sids->trusted_installer_sid = NULL;
    }
}

static int init_trusted_sids(trusted_sids *sids)
{
    memset(sids, 0, sizeof *sids);

    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return 0;

    DWORD needed = 0;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    if (needed == 0 || needed > 65536u) {
        (void)CloseHandle(token);
        return 0;
    }
    sids->token_user_buf = (uint8_t *)malloc(needed);
    if (sids->token_user_buf == NULL) {
        (void)CloseHandle(token);
        return 0;
    }
    if (!GetTokenInformation(token, TokenUser, sids->token_user_buf, needed, &needed)) {
        (void)CloseHandle(token);
        free_trusted_sids(sids);
        return 0;
    }
    (void)CloseHandle(token);
    sids->user_sid = ((const TOKEN_USER *)(const void *)sids->token_user_buf)->User.Sid;
    if (sids->user_sid == NULL) {
        free_trusted_sids(sids);
        return 0;
    }

    DWORD size = (DWORD)sizeof sids->system_sid;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, sids->system_sid, &size)) {
        free_trusted_sids(sids);
        return 0;
    }
    size = (DWORD)sizeof sids->admins_sid;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sids->admins_sid, &size)) {
        free_trusted_sids(sids);
        return 0;
    }
    size = (DWORD)sizeof sids->owner_rights_sid;
    if (!CreateWellKnownSid(WinCreatorOwnerRightsSid, NULL, sids->owner_rights_sid, &size)) {
        free_trusted_sids(sids);
        return 0;
    }
    if (!ConvertStringSidToSidW(k_trusted_installer_sid_str, &sids->trusted_installer_sid) ||
        sids->trusted_installer_sid == NULL) {
        free_trusted_sids(sids);
        return 0;
    }
    return 1;
}

static int is_trusted_owner_sid(PSID sid, const trusted_sids *sids)
{
    if (sid == NULL || !IsValidSid(sid))
        return 0;
    return EqualSid(sid, sids->user_sid) != 0 ||
           EqualSid(sid, (PSID)(void *)sids->system_sid) != 0 ||
           EqualSid(sid, (PSID)(void *)sids->admins_sid) != 0 ||
           EqualSid(sid, sids->trusted_installer_sid) != 0;
}

static int is_trusted_ace_sid(PSID sid, const trusted_sids *sids)
{
    /* Caller only invokes this after confirming the object owner is trusted,
     * so OWNER RIGHTS (S-1-3-4) applies strictly to a trusted owner. */
    return is_trusted_owner_sid(sid, sids) ||
           EqualSid(sid, (PSID)(void *)sids->owner_rights_sid) != 0;
}

static int is_sep(wchar_t ch)
{
    return ch == L'\\' || ch == L'/';
}

static int is_windows_unc_or_device_path_w(const wchar_t *path, size_t len)
{
    if (len >= 2u && is_sep(path[0]) && is_sep(path[1]))
        return 1;
    if (len >= 4u && is_sep(path[0]) && path[1] == L'?' && path[2] == L'?' && is_sep(path[3]))
        return 1;
    return 0;
}

static int is_windows_drive_absolute_path_w(const wchar_t *path, size_t len)
{
    if (len < 3u)
        return 0;
    int upper = (path[0] >= L'A' && path[0] <= L'Z');
    int lower = (path[0] >= L'a' && path[0] <= L'z');
    if (!(upper || lower) || path[1] != L':' || !is_sep(path[2]))
        return 0;
    /* Reject NTFS alternate data streams or any secondary colon after X: */
    for (size_t i = 2u; i < len; ++i) {
        if (path[i] == L':')
            return 0;
    }
    return 1;
}

/* Matches .NET WindowsNativeLibrary.VerifyDriveRoot + IsDirectLocalDrive:
 * requires a local drive type and a first QueryDosDeviceW mapping of the form
 * "\Device\<VolumeName>" with no nested path separators (refusing subst "\??\...",
 * network redirectors "\Device\LanmanRedirector\...", and subdirectory aliases). */
static int verify_direct_local_drive_root(const wchar_t *norm_path)
{
    if (norm_path == NULL || !is_windows_drive_absolute_path_w(norm_path, wcslen(norm_path)))
        return 0;

    wchar_t root[4];
    root[0] = norm_path[0];
    root[1] = L':';
    root[2] = L'\\';
    root[3] = L'\0';

    UINT dt = GetDriveTypeW(root);
    if (dt != DRIVE_FIXED && dt != DRIVE_REMOVABLE && dt != DRIVE_RAMDISK && dt != DRIVE_CDROM)
        return 0;

    wchar_t drive[3];
    drive[0] = norm_path[0];
    drive[1] = L':';
    drive[2] = L'\0';

    wchar_t targets[1024];
    SetLastError(ERROR_SUCCESS);
    DWORD got = QueryDosDeviceW(drive, targets, 1024u);
    if (got == 0u || got > 1024u)
        return 0;

    size_t first_len = 0u;
    while (first_len < (size_t)got && targets[first_len] != L'\0')
        ++first_len;
    if (first_len >= (size_t)got)
        return 0;

    static const wchar_t k_device_prefix[] = L"\\Device\\";
    const size_t prefix_len = 8u;
    if (first_len <= prefix_len)
        return 0;
    if (CompareStringOrdinal(targets, (int)prefix_len,
                             k_device_prefix, (int)prefix_len, TRUE) != CSTR_EQUAL)
        return 0;

    for (size_t i = prefix_len; i < first_len; ++i) {
        if (targets[i] == L'\\' || targets[i] == L'/')
            return 0;
    }
    return 1;
}

/* Verifies from the open handle that:
 *  1) FileRemoteProtocolInfo does not succeed (second layer against remote/SMB handles);
 *  2) GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) starts with "\\?\",
 *     strips to a drive-absolute path (not "\\?\UNC\..." or "\\?\Volume{...}"), and
 *     ordinally matches expected_norm_path case-insensitively (refusing subst, mapped
 *     network drives, 8.3 short names, junctions/symlinks, and volume mount points). */
static int verify_handle_local_final_path(HANDLE handle, const wchar_t *expected_norm_path)
{
    if (handle == INVALID_HANDLE_VALUE || expected_norm_path == NULL)
        return 0;

    FILE_REMOTE_PROTOCOL_INFO rpi;
    memset(&rpi, 0, sizeof rpi);
    if (GetFileInformationByHandleEx(handle, FileRemoteProtocolInfo, &rpi, (DWORD)sizeof rpi) != 0)
        return 0;

    DWORD cap = 512u;
    wchar_t *buf = (wchar_t *)malloc((size_t)cap * sizeof(wchar_t));
    if (buf == NULL)
        return 0;

    DWORD got = GetFinalPathNameByHandleW(handle, buf, cap,
                                          FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (got >= cap) {
        free(buf);
        if (got == 0u || got > PYLOROS_MAX_WIN_PATH_CHARS)
            return 0;
        cap = got + 1u;
        buf = (wchar_t *)malloc((size_t)cap * sizeof(wchar_t));
        if (buf == NULL)
            return 0;
        got = GetFinalPathNameByHandleW(handle, buf, cap,
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    }
    if (got <= 4u || got >= cap) {
        free(buf);
        return 0;
    }
    buf[got] = L'\0';

    int ok = 0;
    if (buf[0] == L'\\' && buf[1] == L'\\' && buf[2] == L'?' && buf[3] == L'\\') {
        const wchar_t *stripped = buf + 4;
        size_t stripped_len = (size_t)(got - 4u);
        if (is_windows_drive_absolute_path_w(stripped, stripped_len) &&
            CompareStringOrdinal(stripped, -1, expected_norm_path, -1, TRUE) == CSTR_EQUAL) {
            ok = 1;
        }
    }
    free(buf);
    return ok;
}

static int check_handle_acl(HANDLE handle, DWORD forbidden_mask, const trusted_sids *sids)
{
    PSID owner_sid = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD sec_rc = GetSecurityInfo(handle, SE_FILE_OBJECT,
                                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   &owner_sid, NULL, &dacl, NULL, &sd);
    if (sec_rc != ERROR_SUCCESS || sd == NULL)
        return 0;

    int ok = 0;
    if (owner_sid == NULL || !is_trusted_owner_sid(owner_sid, sids))
        goto done;
    /* A NULL DACL grants full control to Everyone: fail closed. */
    if (dacl == NULL)
        goto done;

    GENERIC_MAPPING file_map;
    file_map.GenericRead = FILE_GENERIC_READ;
    file_map.GenericWrite = FILE_GENERIC_WRITE;
    file_map.GenericExecute = FILE_GENERIC_EXECUTE;
    file_map.GenericAll = FILE_ALL_ACCESS;

    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        LPVOID raw_ace = NULL;
        if (!GetAce(dacl, i, &raw_ace) || raw_ace == NULL)
            goto done;
        const ACE_HEADER *hdr = (const ACE_HEADER *)raw_ace;
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE)
            continue;
        /* Reject conditional ACEs (XA), callback ACEs, object ACEs, or any unknown type. */
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE)
            goto done;
        if ((hdr->AceFlags & INHERIT_ONLY_ACE) != 0)
            continue;
        const ACCESS_ALLOWED_ACE *allowed = (const ACCESS_ALLOWED_ACE *)raw_ace;
        DWORD mask = allowed->Mask;
        MapGenericMask(&mask, &file_map);
        if ((mask & forbidden_mask) == 0)
            continue;
        PSID ace_sid = (PSID)(void *)&((ACCESS_ALLOWED_ACE *)raw_ace)->SidStart;
        if (!is_trusted_ace_sid(ace_sid, sids))
            goto done;
    }
    ok = 1;

done:
    (void)LocalFree(sd);
    return ok;
}

static int check_regular_non_reparse_file(HANDLE handle)
{
    if (GetFileType(handle) != FILE_TYPE_DISK)
        return 0;
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(handle, &fi))
        return 0;
    if ((fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return 0;
    if ((fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return 0;
    return 1;
}

static int check_real_directory_handle(HANDLE handle)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(handle, &fi))
        return 0;
    if ((fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        return 0;
    if ((fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return 0;
    return 1;
}

static int get_handle_file_id(HANDLE handle, FILE_ID_INFO *out_id)
{
    memset(out_id, 0, sizeof *out_id);
    return GetFileInformationByHandleEx(handle, FileIdInfo, out_id, (DWORD)sizeof *out_id) != 0;
}

static int same_file_id(const FILE_ID_INFO *a, const FILE_ID_INFO *b)
{
    return a->VolumeSerialNumber == b->VolumeSerialNumber &&
           memcmp(&a->FileId, &b->FileId, sizeof a->FileId) == 0;
}

static wchar_t *dup_backslash_path(const wchar_t *file_path)
{
    size_t len = wcslen(file_path);
    if (len == 0u || len >= PYLOROS_MAX_WIN_PATH_CHARS)
        return NULL;
    wchar_t *buf = (wchar_t *)malloc((len + 1u) * sizeof(wchar_t));
    if (buf == NULL)
        return NULL;
    for (size_t i = 0; i < len; ++i)
        buf[i] = (file_path[i] == L'/') ? L'\\' : file_path[i];
    buf[len] = L'\0';
    return buf;
}

static wchar_t *extract_parent_dir(const wchar_t *file_path)
{
    size_t len = wcslen(file_path);
    if (len < 4u || len >= PYLOROS_MAX_WIN_PATH_CHARS)
        return NULL;
    wchar_t *buf = (wchar_t *)malloc((len + 1u) * sizeof(wchar_t));
    if (buf == NULL)
        return NULL;
    for (size_t i = 0; i < len; ++i)
        buf[i] = (file_path[i] == L'/') ? L'\\' : file_path[i];
    buf[len] = L'\0';

    /* Strip trailing filename component. */
    size_t last_sep = len;
    for (size_t i = len; i > 0; --i) {
        if (buf[i - 1u] == L'\\') {
            last_sep = i - 1u;
            break;
        }
    }
    if (last_sep == len || last_sep < 2u || last_sep + 1u >= len) {
        free(buf);
        return NULL;
    }
    if (last_sep == 2u) {
        /* Root directory, e.g. C:\pyloros.dll -> C:\ */
        buf[3] = L'\0';
    } else {
        buf[last_sep] = L'\0';
    }
    return buf;
}

static int check_same_parent_directory(const wchar_t *bridge_path, const wchar_t *core_path)
{
    wchar_t *bridge_dir = extract_parent_dir(bridge_path);
    wchar_t *core_dir = extract_parent_dir(core_path);
    int ok = 0;
    HANDLE h_bridge = INVALID_HANDLE_VALUE;
    HANDLE h_core = INVALID_HANDLE_VALUE;

    if (bridge_dir == NULL || core_dir == NULL)
        goto cleanup;

    h_bridge = CreateFileW(bridge_dir, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    h_core = CreateFileW(core_dir, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_bridge == INVALID_HANDLE_VALUE || h_core == INVALID_HANDLE_VALUE)
        goto cleanup;
    if (!check_real_directory_handle(h_bridge) || !check_real_directory_handle(h_core))
        goto cleanup;
    if (!verify_handle_local_final_path(h_bridge, bridge_dir) ||
        !verify_handle_local_final_path(h_core, core_dir))
        goto cleanup;

    FILE_ID_INFO id_bridge;
    FILE_ID_INFO id_core;
    if (!get_handle_file_id(h_bridge, &id_bridge) || !get_handle_file_id(h_core, &id_core))
        goto cleanup;
    ok = same_file_id(&id_bridge, &id_core);

cleanup:
    if (h_core != INVALID_HANDLE_VALUE)
        (void)CloseHandle(h_core);
    if (h_bridge != INVALID_HANDLE_VALUE)
        (void)CloseHandle(h_bridge);
    free(core_dir);
    free(bridge_dir);
    return ok;
}

static int check_directory_chain(const wchar_t *file_path, const trusted_sids *sids, int *out_err)
{
    wchar_t *cur = extract_parent_dir(file_path);
    if (cur == NULL) {
        *out_err = PYLOROS_WIN_ERR_PATH;
        return 0;
    }

    int ok = 0;
    int is_lib_dir = 1;
    for (;;) {
        HANDLE h_dir = CreateFileW(cur, READ_CONTROL | FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING,
                                   FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h_dir == INVALID_HANDLE_VALUE) {
            *out_err = PYLOROS_WIN_ERR_PATH;
            goto cleanup;
        }
        if (!check_real_directory_handle(h_dir) ||
            !verify_handle_local_final_path(h_dir, cur)) {
            (void)CloseHandle(h_dir);
            *out_err = PYLOROS_WIN_ERR_PATH;
            goto cleanup;
        }
        int acl_ok = check_handle_acl(h_dir,
                                      is_lib_dir ? FORBIDDEN_LIB_DIR_MASK : FORBIDDEN_PARENT_DIR_MASK,
                                      sids);
        (void)CloseHandle(h_dir);
        if (!acl_ok) {
            *out_err = PYLOROS_WIN_ERR_ACL;
            goto cleanup;
        }

        size_t len = wcslen(cur);
        if (len == 3u && cur[1] == L':' && cur[2] == L'\\') {
            ok = 1;
            break;
        }
        size_t last_sep = len;
        for (size_t i = len; i > 0; --i) {
            if (cur[i - 1u] == L'\\') {
                last_sep = i - 1u;
                break;
            }
        }
        if (last_sep == len || last_sep < 2u)
            goto cleanup;
        if (last_sep == 2u) {
            cur[3] = L'\0';
        } else {
            cur[last_sep] = L'\0';
        }
        is_lib_dir = 0;
    }

cleanup:
    free(cur);
    return ok;
}

static wchar_t *get_module_file_path(HMODULE mod)
{
    DWORD cap = 512u;
    for (;;) {
        wchar_t *buf = (wchar_t *)malloc((size_t)cap * sizeof(wchar_t));
        if (buf == NULL)
            return NULL;
        SetLastError(ERROR_SUCCESS);
        DWORD got = GetModuleFileNameW(mod, buf, cap);
        if (got == 0) {
            free(buf);
            return NULL;
        }
        if (got < cap - 1u && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            buf[got] = L'\0';
            return buf;
        }
        free(buf);
        if (cap >= PYLOROS_MAX_WIN_PATH_CHARS)
            return NULL;
        cap *= 2u;
    }
}

static int verify_module_matches_handle(HMODULE mod, HANDLE expected_handle)
{
    wchar_t *mod_path = get_module_file_path(mod);
    if (mod_path == NULL)
        return 0;

    int ok = 0;
    HANDLE h_mod = CreateFileW(mod_path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_mod == INVALID_HANDLE_VALUE)
        goto cleanup;

    FILE_ID_INFO expected_id;
    FILE_ID_INFO mod_id;
    if (get_handle_file_id(expected_handle, &expected_id) &&
        get_handle_file_id(h_mod, &mod_id)) {
        ok = same_file_id(&expected_id, &mod_id);
    }

cleanup:
    if (h_mod != INVALID_HANDLE_VALUE)
        (void)CloseHandle(h_mod);
    free(mod_path);
    return ok;
}

static int hash_file_handle_sha256(HANDLE handle, uint8_t out_hash[32])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    uint8_t *buf = NULL;
    int ok = 0;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0)
        goto cleanup;
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) != 0)
        goto cleanup;
    buf = (uint8_t *)malloc(65536u);
    if (buf == NULL)
        goto cleanup;

    for (;;) {
        DWORD got = 0;
        if (!ReadFile(handle, buf, 65536u, &got, NULL))
            goto cleanup;
        if (got == 0)
            break;
        if (BCryptHashData(hash, buf, got, 0) != 0)
            goto cleanup;
    }
    if (BCryptFinishHash(hash, out_hash, 32u, 0) != 0)
        goto cleanup;
    ok = 1;

cleanup:
    free(buf);
    if (hash != NULL)
        (void)BCryptDestroyHash(hash);
    if (alg != NULL)
        (void)BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static int ct_equal_32(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    for (size_t i = 0; i < 32u; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static int resolve_proc(HMODULE mod, const char *name, void *dst, size_t dst_size)
{
    FARPROC proc = GetProcAddress(mod, name);
    if (proc == NULL || dst_size != sizeof(FARPROC))
        return 0;
    memcpy(dst, &proc, sizeof(FARPROC));
    return 1;
}

static int bind_api_table(HMODULE mod, pyloros_api_table *out)
{
    memset(out, 0, sizeof *out);
    return resolve_proc(mod, "pyloros_abi_version", &out->abi_version, sizeof out->abi_version) &&
           resolve_proc(mod, "pyloros_client_open_remote", &out->client_open_remote, sizeof out->client_open_remote) &&
           resolve_proc(mod, "pyloros_attempt_start", &out->attempt_start, sizeof out->attempt_start) &&
           resolve_proc(mod, "pyloros_attempt_poll", &out->attempt_poll, sizeof out->attempt_poll) &&
           resolve_proc(mod, "pyloros_attempt_get_prompt", &out->attempt_get_prompt, sizeof out->attempt_get_prompt) &&
           resolve_proc(mod, "pyloros_attempt_ack_prompt", &out->attempt_ack_prompt, sizeof out->attempt_ack_prompt) &&
           resolve_proc(mod, "pyloros_attempt_cancel", &out->attempt_cancel, sizeof out->attempt_cancel) &&
           resolve_proc(mod, "pyloros_attempt_release", &out->attempt_release, sizeof out->attempt_release) &&
           resolve_proc(mod, "pyloros_client_close", &out->client_close, sizeof out->client_close) &&
           resolve_proc(mod, "pyloros_client_release", &out->client_release, sizeof out->client_release);
}

const pyloros_api_table *pyloros_win_get_api(void)
{
    if (InterlockedCompareExchange(&g_state, 0, 0) != PYLOROS_WIN_STATE_READY ||
        g_core_module == NULL || g_core_handle == INVALID_HANDLE_VALUE)
        return NULL;
    return &g_api;
}

int pyloros_win_load_core(const wchar_t *bridge_path,
                          const wchar_t *core_path,
                          const uint8_t core_sha256[32])
{
    int rc = PYLOROS_WIN_ERR_ARGUMENT;
    trusted_sids sids;
    int sids_init = 0;
    wchar_t *norm_bridge = NULL;
    wchar_t *norm_core = NULL;
    HANDLE h_bridge = INVALID_HANDLE_VALUE;
    HANDLE h_core = INVALID_HANDLE_VALUE;
    HMODULE core_mod = NULL;

    AcquireSRWLockExclusive(&g_loader_lock);

    LONG state = InterlockedCompareExchange(&g_state, 0, 0);
    if (state == PYLOROS_WIN_STATE_POISONED) {
        ReleaseSRWLockExclusive(&g_loader_lock);
        return PYLOROS_WIN_ERR_POISONED;
    }
    if (state == PYLOROS_WIN_STATE_READY) {
        ReleaseSRWLockExclusive(&g_loader_lock);
        return PYLOROS_WIN_ERR_ALREADY;
    }

    if (bridge_path == NULL || core_path == NULL || core_sha256 == NULL) {
        rc = PYLOROS_WIN_ERR_ARGUMENT;
        goto poison;
    }

    size_t bridge_len = wcslen(bridge_path);
    size_t core_len = wcslen(core_path);
    if (is_windows_unc_or_device_path_w(bridge_path, bridge_len) ||
        is_windows_unc_or_device_path_w(core_path, core_len) ||
        !is_windows_drive_absolute_path_w(bridge_path, bridge_len) ||
        !is_windows_drive_absolute_path_w(core_path, core_len)) {
        rc = PYLOROS_WIN_ERR_PATH;
        goto poison;
    }
    norm_bridge = dup_backslash_path(bridge_path);
    norm_core = dup_backslash_path(core_path);
    if (norm_bridge == NULL || norm_core == NULL ||
        !verify_direct_local_drive_root(norm_bridge) ||
        !verify_direct_local_drive_root(norm_core) ||
        !check_same_parent_directory(norm_bridge, norm_core)) {
        rc = PYLOROS_WIN_ERR_PATH;
        goto poison;
    }

    if (!init_trusted_sids(&sids)) {
        rc = PYLOROS_WIN_ERR_ACL;
        goto poison;
    }
    sids_init = 1;

    /* 1. Detection after load: re-check the bridge itself (identity + raw DACL + directory chain). */
    HMODULE self_mod = NULL;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(const void *)&g_module_anchor, &self_mod) ||
        self_mod == NULL) {
        rc = PYLOROS_WIN_ERR_IDENTITY;
        goto poison;
    }
    h_bridge = CreateFileW(norm_bridge, FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ,
                           NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_bridge == INVALID_HANDLE_VALUE || !check_regular_non_reparse_file(h_bridge)) {
        rc = PYLOROS_WIN_ERR_OPEN;
        goto poison;
    }
    if (!verify_handle_local_final_path(h_bridge, norm_bridge)) {
        rc = PYLOROS_WIN_ERR_PATH;
        goto poison;
    }
    if (!verify_module_matches_handle(self_mod, h_bridge)) {
        rc = PYLOROS_WIN_ERR_IDENTITY;
        goto poison;
    }
    if (!check_handle_acl(h_bridge, FORBIDDEN_FILE_MASK, &sids)) {
        rc = PYLOROS_WIN_ERR_ACL;
        goto poison;
    }

    /* 2. Open pyloros.dll with share READ only; keep the handle for the life of the module. */
    h_core = CreateFileW(norm_core, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                         FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_core == INVALID_HANDLE_VALUE || !check_regular_non_reparse_file(h_core)) {
        rc = PYLOROS_WIN_ERR_OPEN;
        goto poison;
    }
    if (!verify_handle_local_final_path(h_core, norm_core)) {
        rc = PYLOROS_WIN_ERR_PATH;
        goto poison;
    }

    /* Ensure bridge and core are distinct files. */
    {
        FILE_ID_INFO id_bridge;
        FILE_ID_INFO id_core;
        if (!get_handle_file_id(h_bridge, &id_bridge) ||
            !get_handle_file_id(h_core, &id_core) ||
            same_file_id(&id_bridge, &id_core)) {
            rc = PYLOROS_WIN_ERR_IDENTITY;
            goto poison;
        }
    }

    /* 3. Prevention before load: raw DACL of pyloros.dll + shared directory chain up to root. */
    if (!check_handle_acl(h_core, FORBIDDEN_FILE_MASK, &sids)) {
        rc = PYLOROS_WIN_ERR_ACL;
        goto poison;
    }
    {
        int chain_err = PYLOROS_WIN_ERR_ACL;
        if (!check_directory_chain(norm_core, &sids, &chain_err)) {
            rc = chain_err;
            goto poison;
        }
    }

    /* 4. Independent SHA-256 directly from the held h_core handle. */
    uint8_t actual_hash[32];
    if (!hash_file_handle_sha256(h_core, actual_hash) ||
        !ct_equal_32(actual_hash, core_sha256)) {
        rc = PYLOROS_WIN_ERR_DIGEST;
        goto poison;
    }

    /* 5. Refuse if a module was already loaded from norm_core (e.g. loaded earlier, renamed on
     *    disk, and replaced at norm_core, where LoadLibraryExW could return the old image while
     *    its PEB FullDllName resolves to the newly placed file). A lookalike pyloros.dll loaded
     *    from a different directory has a different FullDllName and is unaffected. */
    {
        HMODULE existing_mod = NULL;
        if (GetModuleHandleW(norm_core) != NULL ||
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               norm_core, &existing_mod) != 0 ||
            existing_mod != NULL) {
            rc = PYLOROS_WIN_ERR_IDENTITY;
            goto poison;
        }
    }

    /* 6. Load pyloros.dll by full real path, restricting its static imports to System32. */
    core_mod = LoadLibraryExW(norm_core, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (core_mod == NULL) {
        rc = PYLOROS_WIN_ERR_LOAD;
        goto poison;
    }

    /* 7. Verify the returned HMODULE resolves to the exact VolumeSerialNumber + FileId checked. */
    if (!verify_module_matches_handle(core_mod, h_core)) {
        rc = PYLOROS_WIN_ERR_IDENTITY;
        goto poison;
    }

    /* 8. Bind all 10 ABI 1.0 exports strictly from core_mod and check ABI version. */
    pyloros_api_table table;
    if (!bind_api_table(core_mod, &table)) {
        rc = PYLOROS_WIN_ERR_SYMBOL;
        goto poison;
    }
    uint32_t v = table.abi_version();
    if ((v >> 16) != (PYLOROS_ABI_V1_0 >> 16) || v < PYLOROS_ABI_V1_0) {
        rc = PYLOROS_WIN_ERR_ABI;
        goto poison;
    }

    /* Commit: keep h_core open for the lifetime of the module so it cannot be swapped/renamed. */
    g_api = table;
    g_core_module = core_mod;
    g_core_handle = h_core;
    (void)InterlockedExchange(&g_state, PYLOROS_WIN_STATE_READY);

    (void)CloseHandle(h_bridge);
    free_trusted_sids(&sids);
    free(norm_core);
    free(norm_bridge);
    ReleaseSRWLockExclusive(&g_loader_lock);
    return PYLOROS_WIN_OK;

poison:
    if (core_mod != NULL)
        (void)FreeLibrary(core_mod);
    if (h_core != INVALID_HANDLE_VALUE)
        (void)CloseHandle(h_core);
    if (h_bridge != INVALID_HANDLE_VALUE)
        (void)CloseHandle(h_bridge);
    if (sids_init)
        free_trusted_sids(&sids);
    free(norm_core);
    free(norm_bridge);
    memset(&g_api, 0, sizeof g_api);
    (void)InterlockedExchange(&g_state, PYLOROS_WIN_STATE_POISONED);
    ReleaseSRWLockExclusive(&g_loader_lock);
    return rc;
}
