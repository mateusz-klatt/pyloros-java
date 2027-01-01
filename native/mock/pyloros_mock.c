/* Test double for libpyloros ABI 1.0, used only by the Java binding tests.
 *
 * It implements the frozen declarations in pyloros/pyloros.h without any
 * network, TLS or reader access. The account reference selects a scripted
 * scenario ("mock:<name>"); the state advances on each poll. Contract rules
 * that the managed layer depends on are enforced: handle validation, prompt
 * read-before-ACK, one ACK per prompt, terminal immutability, release
 * idempotence and drain accounting for client_close.
 *
 * All data here is synthetic. Never use real keys, codes or host names.
 */
#define PYLOROS_BUILDING_LIBRARY 1
#include <pyloros/pyloros.h>

#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# include <windows.h>
#else
# include <pthread.h>
#endif
#include <stdlib.h>
#include <string.h>

#define MAX_SLOTS 64
#define TYPE_CLIENT 1u
#define TYPE_ATTEMPT 2u

enum scenario {
    SC_VERIFY,        /* prompt, ACK, then VERIFIED with key 'arg' */
    SC_EARLY,         /* prompt with a buffered 200: VERIFIED + RESPONSE_BEFORE_ACK after ACK */
    SC_WRONG_KEY,     /* prompt, ACK, NOT_VERIFIED */
    SC_REJECT,        /* prompt, then REJECTED without waiting for ACK */
    SC_HOST_DENIED,   /* HOST_DENIED before any prompt */
    SC_HANG,          /* prompt, ACK, then PENDING until cancel */
    SC_BAD_CODE,      /* prompt whose comparison code violates the format */
    SC_BAD_DNS,       /* prompt whose DNS name contains a forbidden byte */
    SC_BAD_INDEX,     /* VERIFIED with an out-of-range key index */
    SC_BAD_PROFILE,   /* VERIFIED with a profile that differs from the key */
    SC_UNKNOWN_FLAG,  /* VERIFIED with an unknown result flag */
    SC_UNKNOWN_STATE, /* successful poll with a future state value */
    SC_BIG_HANDLE,    /* attempt token above INT64_MAX */
    SC_ZERO_HANDLE,   /* success without an attempt token */
    SC_OUTSIDE_MASK,  /* VERIFIED with an enrolled key whose profile is not allowed */
    SC_UNACKED,       /* contract breach: VERIFIED once the prompt is read, before any ACK */
    SC_INSTANT,       /* VERIFIED at the moment of a valid ACK */
    SC_POLL_ERROR,    /* poll fails with PYLOROS_E_INTERNAL */
    SC_PROMPT_ERROR,  /* get_prompt fails with PYLOROS_E_INTERNAL */
    SC_PROMPT_GONE,   /* the first get_prompt reports E_NO_PROMPT although poll said PROMPT */
    SC_CODE_SIZE,     /* comparison code of 8 bytes */
    SC_LONG_HOST,     /* DNS name of 254 bytes */
    SC_HUGE_HOST,     /* declared size of the DNS name above its buffer */
    SC_HUGE_CODE,     /* declared size of the comparison code above its buffer */
    SC_ZERO_ID,       /* prompt id 0 */
    SC_ACK_MISMATCH,  /* get_prompt reports an id that the ACK then rejects (E_PROMPT_ID) */
    SC_DIRTY_FAILURE  /* NOT_VERIFIED with a key index set */
};

struct slot {
    uint32_t type;      /* 0 when free */
    uint64_t gen;
    uint32_t refs;      /* client: live attempts; attempt: unused */
    int closed;         /* client only */
    /* attempt fields */
    uint32_t client_slot;
    enum scenario sc;
    uint32_t arg;
    uint32_t key_count;
    uint32_t key_profiles[16];
    uint32_t allowed;
    int gone_reads;
    int polls;
    int prompt_ready;
    int prompt_read;
    int acked;
    uint64_t prompt_id;
    pyloros_result_v1 terminal; /* state 0 while unresolved */
};

#ifdef _WIN32
static SRWLOCK g_lock = SRWLOCK_INIT;
static void lock_slots(void) { AcquireSRWLockExclusive(&g_lock); }
static void unlock_slots(void) { ReleaseSRWLockExclusive(&g_lock); }
#else
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock_slots(void) { pthread_mutex_lock(&g_lock); }
static void unlock_slots(void) { pthread_mutex_unlock(&g_lock); }
#endif
static struct slot g_slots[MAX_SLOTS];
static uint64_t g_next_gen = 1;
static uint64_t g_next_prompt = 0x5150;

static uint32_t mock_abi(void)
{
#ifdef _WIN32
    char buf[64];
    DWORD n = GetEnvironmentVariableA("PYLOROS_MOCK_ABI", buf, (DWORD)sizeof buf);
    if (n > 0 && n < sizeof buf)
        return (uint32_t)strtoul(buf, NULL, 0);
    return PYLOROS_ABI_V1_0;
#else
    const char *v = getenv("PYLOROS_MOCK_ABI");
    if (v && *v)
        return (uint32_t)strtoul(v, NULL, 0);
    return PYLOROS_ABI_V1_0;
#endif
}

static int is_absolute_mock_path(const uint8_t *path, uint32_t size)
{
#ifdef _WIN32
    if (size < 3u)
        return 0;
    int upper = path[0] >= 'A' && path[0] <= 'Z';
    int lower = path[0] >= 'a' && path[0] <= 'z';
    return (upper || lower) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
#else
    return size > 0u && path[0] == '/';
#endif
}

static uintptr_t make_token(uint32_t slot, uint32_t type, uint64_t gen)
{
    return (uintptr_t)((gen << 16) | ((uint64_t)slot << 2) | type);
}

/* The top bit, set in the tokens of the big-handle scenarios. lookup() ignores it, so such a token
 * can be released. It also shows a bridge that passes on a negative token: that one works here. */
#define BIG_HANDLE_BIT ((uintptr_t)0x8000000000000000ull)

/* Returns the slot index or -1. Caller holds g_lock. */
static int lookup(uintptr_t token, uint32_t type)
{
    if (token == 0 || token == UINTPTR_MAX)
        return -1;
    token &= ~BIG_HANDLE_BIT;
    uint32_t t = (uint32_t)(token & 3u);
    uint32_t s = (uint32_t)((token >> 2) & 0x3fffu);
    uint64_t gen = (uint64_t)token >> 16;
    if (t != type || s >= MAX_SLOTS)
        return -1;
    if (g_slots[s].type != type || g_slots[s].gen != gen)
        return -1;
    return (int)s;
}

static int alloc_slot(uint32_t type)
{
    for (int i = 0; i < MAX_SLOTS; ++i) {
        if (g_slots[i].type == 0) {
            memset(&g_slots[i], 0, sizeof g_slots[i]);
            g_slots[i].type = type;
            g_slots[i].gen = g_next_gen++;
            return i;
        }
    }
    return -1;
}

static int utf8_valid(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n;) {
        uint8_t c = p[i];
        if (c == 0)
            return 0;
        uint32_t len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (len == 0 || i + len > n)
            return 0;
        for (uint32_t k = 1; k < len; ++k)
            if ((p[i + k] & 0xc0) != 0x80)
                return 0;
        i += len;
    }
    return 1;
}

static int known_profile(uint32_t p)
{
    return p == PYLOROS_PROFILE_PIV_P256 || p == PYLOROS_PROFILE_MASTERCARD_CDA ||
           p == PYLOROS_PROFILE_VISA_FDDA;
}

static int parse_scenario(const uint8_t *a, uint32_t n, enum scenario *sc, uint32_t *arg)
{
    static const struct { const char *name; enum scenario sc; } table[] = {
        {"verify", SC_VERIFY}, {"early", SC_EARLY}, {"wrong-key", SC_WRONG_KEY},
        {"reject", SC_REJECT}, {"host-denied", SC_HOST_DENIED}, {"hang", SC_HANG},
        {"bad-code", SC_BAD_CODE}, {"bad-dns", SC_BAD_DNS}, {"bad-index", SC_BAD_INDEX},
        {"bad-profile", SC_BAD_PROFILE}, {"unknown-flag", SC_UNKNOWN_FLAG},
        {"unknown-state", SC_UNKNOWN_STATE}, {"big-handle", SC_BIG_HANDLE},
        {"zero-handle", SC_ZERO_HANDLE}, {"huge-host", SC_HUGE_HOST}, {"huge-code", SC_HUGE_CODE},
        {"outside-mask", SC_OUTSIDE_MASK}, {"unacked", SC_UNACKED},
        {"instant", SC_INSTANT}, {"poll-error", SC_POLL_ERROR},
        {"prompt-error", SC_PROMPT_ERROR}, {"prompt-gone", SC_PROMPT_GONE},
        {"code-size", SC_CODE_SIZE}, {"long-host", SC_LONG_HOST}, {"zero-id", SC_ZERO_ID},
        {"ack-mismatch", SC_ACK_MISMATCH}, {"dirty-failure", SC_DIRTY_FAILURE},
    };
    char buf[64];
    if (n < 5 || n >= sizeof buf || memcmp(a, "mock:", 5) != 0)
        return 0;
    memcpy(buf, a + 5, n - 5);
    buf[n - 5] = 0;
    *arg = 0;
    char *colon = strchr(buf, ':');
    if (colon) {
        *colon = 0;
        *arg = (uint32_t)strtoul(colon + 1, NULL, 10);
    }
    for (size_t i = 0; i < sizeof table / sizeof table[0]; ++i) {
        if (strcmp(buf, table[i].name) == 0) {
            *sc = table[i].sc;
            return 1;
        }
    }
    return 0;
}

static void set_terminal(struct slot *a, pyloros_state_t state, uint32_t key, uint32_t profile,
                         uint32_t flags)
{
    a->terminal.struct_size = sizeof(pyloros_result_v1);
    a->terminal.state = state;
    a->terminal.key_index = key;
    a->terminal.profile = profile;
    a->terminal.flags = flags;
    a->terminal.reserved = 0;
}

static void finish_attempt_refs(struct slot *a)
{
    struct slot *c = &g_slots[a->client_slot];
    if (c->refs > 0)
        c->refs--;
    if (c->type == 0xffu && c->refs == 0) /* client released earlier, last attempt gone */
        memset(c, 0, sizeof *c);
}

/* The name of the configuration file selects the scenario of a client. */
static int is_config_named(const uint8_t *path, uint32_t size, const char *name)
{
    size_t n = strlen(name);
    return size > n && (path[size - n - 1] == '/' || path[size - n - 1] == '\\') &&
           memcmp(path + size - n, name, n) == 0;
}

PYLOROS_API uint32_t PYLOROS_CALL pyloros_abi_version(void) PYLOROS_NOTHROW
{
    return mock_abi();
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_open_remote(
    const uint8_t *path, uint32_t size, pyloros_client_t *out) PYLOROS_NOTHROW
{
    if (out == NULL)
        return PYLOROS_E_ARGUMENT;
    *out = 0;
    if (path == NULL || size == 0 || size > 4096 || !is_absolute_mock_path(path, size) || !utf8_valid(path, size))
        return PYLOROS_E_ARGUMENT;
    if (is_config_named(path, size, "bad-ca.conf"))
        return PYLOROS_E_CONFIG;
    if (is_config_named(path, size, "zero-handle.conf"))
        return PYLOROS_OK;
    lock_slots();
    int s = alloc_slot(TYPE_CLIENT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_CAPACITY;
    }
    *out = make_token((uint32_t)s, TYPE_CLIENT, g_slots[s].gen);
    if (is_config_named(path, size, "big-handle.conf"))
        *out |= BIG_HANDLE_BIT;
    unlock_slots();
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_start(
    pyloros_client_t client, const pyloros_start_v1 *in, pyloros_attempt_t *out) PYLOROS_NOTHROW
{
    if (out == NULL)
        return PYLOROS_E_ARGUMENT;
    *out = 0;
    if (in == NULL)
        return PYLOROS_E_ARGUMENT;
    if (in->struct_size != sizeof(pyloros_start_v1))
        return PYLOROS_E_ABI;
    if (in->timeout_ms != 0 && (in->timeout_ms < 100 || in->timeout_ms > 60000))
        return PYLOROS_E_ARGUMENT;
    if (in->account_utf8.reserved != 0 || in->account_utf8.data == NULL ||
        in->account_utf8.size == 0 || in->account_utf8.size > 256 ||
        !utf8_valid(in->account_utf8.data, in->account_utf8.size))
        return PYLOROS_E_ARGUMENT;
    if (in->allowed_profiles == 0 || (in->allowed_profiles & ~7u) != 0)
        return PYLOROS_E_POLICY;
    if (in->keys == NULL || in->key_count == 0 || in->key_count > 16)
        return PYLOROS_E_KEY;
    uint32_t enrolled = 0;
    for (uint32_t i = 0; i < in->key_count; ++i) {
        const pyloros_key_v1 *k = &in->keys[i];
        if (k->reserved != 0 || k->public_key_pem.reserved != 0)
            return PYLOROS_E_ARGUMENT;
        if (!known_profile(k->profile) || k->public_key_pem.data == NULL ||
            k->public_key_pem.size == 0 || k->public_key_pem.size > 16384)
            return PYLOROS_E_KEY;
        for (uint32_t j = 0; j < i; ++j)
            if (in->keys[j].public_key_pem.size == k->public_key_pem.size &&
                memcmp(in->keys[j].public_key_pem.data, k->public_key_pem.data,
                       k->public_key_pem.size) == 0)
                return PYLOROS_E_KEY;
        enrolled |= k->profile;
    }
    if ((enrolled & in->allowed_profiles) == 0)
        return PYLOROS_E_POLICY;

    enum scenario sc = SC_VERIFY;
    uint32_t arg = 0;
    if (!parse_scenario(in->account_utf8.data, in->account_utf8.size, &sc, &arg))
        sc = SC_VERIFY;
    if (sc == SC_ZERO_HANDLE)
        return PYLOROS_OK;

    lock_slots();
    int c = lookup(client, TYPE_CLIENT);
    if (c < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    if (g_slots[c].closed) {
        unlock_slots();
        return PYLOROS_E_CLOSED;
    }
    int s = alloc_slot(TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_CAPACITY;
    }
    struct slot *a = &g_slots[s];
    a->client_slot = (uint32_t)c;
    a->sc = sc;
    a->arg = arg;
    a->key_count = in->key_count;
    for (uint32_t i = 0; i < in->key_count; ++i)
        a->key_profiles[i] = in->keys[i].profile;
    a->allowed = in->allowed_profiles;
    g_slots[c].refs++;
    if (sc == SC_BIG_HANDLE)
        *out = BIG_HANDLE_BIT | make_token((uint32_t)s, TYPE_ATTEMPT, a->gen);
    else
        *out = make_token((uint32_t)s, TYPE_ATTEMPT, a->gen);
    unlock_slots();
    return PYLOROS_OK;
}

/* Advance the scripted state machine by one poll. Caller holds g_lock. */
static void advance(struct slot *a)
{
    a->polls++;
    if (a->terminal.state != 0)
        return;
    uint32_t key = a->arg < a->key_count ? a->arg : 0;
    switch (a->sc) {
    case SC_HOST_DENIED:
        set_terminal(a, PYLOROS_HOST_DENIED, PYLOROS_NO_KEY, 0, 0);
        return;
    case SC_UNKNOWN_STATE:
        set_terminal(a, 99, PYLOROS_NO_KEY, 0, 0);
        return;
    default:
        break;
    }
    if (!a->prompt_ready) {
        if (a->polls >= 2) {
            a->prompt_ready = 1;
            a->prompt_id = g_next_prompt++;
        }
        return;
    }
    if (a->sc == SC_REJECT && a->prompt_read) {
        set_terminal(a, PYLOROS_REJECTED, PYLOROS_NO_KEY, 0, 0);
        return;
    }
    if (!a->acked)
        return;
    switch (a->sc) {
    case SC_VERIFY:
    case SC_BIG_HANDLE:
    case SC_PROMPT_GONE:
        set_terminal(a, PYLOROS_VERIFIED, key, a->key_profiles[key], 0);
        break;
    case SC_EARLY:
        set_terminal(a, PYLOROS_VERIFIED, key, a->key_profiles[key],
                     PYLOROS_RESULT_RESPONSE_BEFORE_ACK);
        break;
    case SC_WRONG_KEY:
        set_terminal(a, PYLOROS_NOT_VERIFIED, PYLOROS_NO_KEY, 0, 0);
        break;
    case SC_BAD_INDEX:
        set_terminal(a, PYLOROS_VERIFIED, a->key_count, a->key_profiles[0], 0);
        break;
    case SC_BAD_PROFILE:
        set_terminal(a, PYLOROS_VERIFIED, key,
                     a->key_profiles[key] == PYLOROS_PROFILE_PIV_P256 ? PYLOROS_PROFILE_VISA_FDDA
                                                                      : PYLOROS_PROFILE_PIV_P256,
                     0);
        break;
    case SC_UNKNOWN_FLAG:
        set_terminal(a, PYLOROS_VERIFIED, key, a->key_profiles[key], 2);
        break;
    case SC_OUTSIDE_MASK: {
        uint32_t k = 0;
        while (k < a->key_count && (a->key_profiles[k] & a->allowed) != 0)
            ++k;
        if (k == a->key_count)
            set_terminal(a, PYLOROS_INTERNAL_ERROR, PYLOROS_NO_KEY, 0, 0);
        else
            set_terminal(a, PYLOROS_VERIFIED, k, a->key_profiles[k], 0);
        break;
    }
    case SC_DIRTY_FAILURE:
        set_terminal(a, PYLOROS_NOT_VERIFIED, 0, 0, 0);
        break;
    default: /* SC_HANG, SC_BAD_CODE, SC_BAD_DNS stay pending */
        break;
    }
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(
    pyloros_attempt_t attempt, pyloros_result_v1 *out) PYLOROS_NOTHROW
{
    if (out == NULL || out->struct_size != sizeof(pyloros_result_v1))
        return out == NULL ? PYLOROS_E_ARGUMENT : PYLOROS_E_ABI;
    lock_slots();
    int s = lookup(attempt, TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    struct slot *a = &g_slots[s];
    if (a->sc == SC_POLL_ERROR) {
        unlock_slots();
        return PYLOROS_E_INTERNAL;
    }
    advance(a);
    if (a->terminal.state != 0) {
        *out = a->terminal;
    } else {
        out->state = (a->prompt_ready && !a->acked) ? PYLOROS_PROMPT : PYLOROS_PENDING;
        out->key_index = PYLOROS_NO_KEY;
        out->profile = 0;
        out->flags = 0;
        out->reserved = 0;
    }
    unlock_slots();
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_get_prompt(
    pyloros_attempt_t attempt, pyloros_prompt_v1 *out) PYLOROS_NOTHROW
{
    if (out == NULL)
        return PYLOROS_E_ARGUMENT;
    if (out->struct_size != sizeof(pyloros_prompt_v1))
        return PYLOROS_E_ABI;
    lock_slots();
    int s = lookup(attempt, TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    struct slot *a = &g_slots[s];
    pyloros_rc_t rc = PYLOROS_OK;
    if (a->terminal.state != 0) {
        rc = PYLOROS_E_RESOLVED;
    } else if (!a->prompt_ready || a->acked) {
        rc = PYLOROS_E_NO_PROMPT;
    } else if (a->sc == SC_PROMPT_ERROR) {
        rc = PYLOROS_E_INTERNAL;
    } else if (a->sc == SC_PROMPT_GONE && a->gone_reads++ == 0) {
        rc = PYLOROS_E_NO_PROMPT;
    } else {
        static char long_host[255];
        if (long_host[0] == 0)
            memset(long_host, 'a', 254);
        static const char dns[] = "reader.example.test";
        static const char bad_dns[] = "reader.example.test\x1b[2J";
        const char *host = a->sc == SC_BAD_DNS ? bad_dns : a->sc == SC_LONG_HOST ? long_host : dns;
        const char *code = a->sc == SC_BAD_CODE ? "ABCD-EFGI" : "7K3M-Q9TZ";
        out->remaining_ms = 14000u - (uint32_t)a->polls * 10u;
        out->prompt_id = a->sc == SC_ZERO_ID ? 0 : a->sc == SC_ACK_MISMATCH ? a->prompt_id + 1 : a->prompt_id;
        out->host_size = (uint32_t)strlen(host);
        out->code_size = a->sc == SC_CODE_SIZE ? 8 : 9;
        memset(out->server_dns, 0, sizeof out->server_dns);
        memset(out->comparison_code, 0, sizeof out->comparison_code);
        memcpy(out->server_dns, host, out->host_size);
        memcpy(out->comparison_code, code, 9);
        if (a->sc == SC_HUGE_HOST)
            out->host_size = (uint32_t)sizeof out->server_dns + 1;
        if (a->sc == SC_HUGE_CODE)
            out->code_size = (uint32_t)sizeof out->comparison_code + 1;
        out->reserved = 0;
        a->prompt_read = 1;
        if (a->sc == SC_UNACKED) {
            uint32_t key = a->arg < a->key_count ? a->arg : 0;
            set_terminal(a, PYLOROS_VERIFIED, key, a->key_profiles[key], 0);
        }
    }
    unlock_slots();
    return rc;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_ack_prompt(
    pyloros_attempt_t attempt, uint64_t prompt_id) PYLOROS_NOTHROW
{
    lock_slots();
    int s = lookup(attempt, TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    struct slot *a = &g_slots[s];
    pyloros_rc_t rc = PYLOROS_OK;
    if (a->terminal.state != 0)
        rc = PYLOROS_E_RESOLVED;
    else if (!a->prompt_ready || !a->prompt_read || a->acked)
        rc = PYLOROS_E_NO_PROMPT;
    else if (prompt_id != a->prompt_id)
        rc = PYLOROS_E_PROMPT_ID;
    else
        a->acked = 1;
    if (rc == PYLOROS_OK && a->sc == SC_INSTANT) {
        uint32_t key = a->arg < a->key_count ? a->arg : 0;
        set_terminal(a, PYLOROS_VERIFIED, key, a->key_profiles[key], 0);
    }
    unlock_slots();
    return rc;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(pyloros_attempt_t attempt) PYLOROS_NOTHROW
{
    lock_slots();
    int s = lookup(attempt, TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    struct slot *a = &g_slots[s];
    pyloros_rc_t rc = PYLOROS_OK;
    if (a->terminal.state != 0)
        rc = PYLOROS_E_RESOLVED;
    else
        set_terminal(a, PYLOROS_CANCELLED, PYLOROS_NO_KEY, 0, 0);
    unlock_slots();
    return rc;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_release(pyloros_attempt_t attempt) PYLOROS_NOTHROW
{
    lock_slots();
    int s = lookup(attempt, TYPE_ATTEMPT);
    if (s < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    struct slot *a = &g_slots[s];
    if (a->terminal.state == 0)
        set_terminal(a, PYLOROS_CANCELLED, PYLOROS_NO_KEY, 0, 0);
    finish_attempt_refs(a);
    memset(a, 0, sizeof *a);
    unlock_slots();
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_close(
    pyloros_client_t client, uint32_t max_wait_ms) PYLOROS_NOTHROW
{
    (void)max_wait_ms; /* The mock never blocks; outstanding work is reported at once. */
    lock_slots();
    int c = lookup(client, TYPE_CLIENT);
    if (c < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    g_slots[c].closed = 1;
    pyloros_rc_t rc = g_slots[c].refs == 0 ? PYLOROS_OK : PYLOROS_E_DRAIN_TIMEOUT;
    unlock_slots();
    return rc;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_release(pyloros_client_t client) PYLOROS_NOTHROW
{
    lock_slots();
    int c = lookup(client, TYPE_CLIENT);
    if (c < 0) {
        unlock_slots();
        return PYLOROS_E_HANDLE;
    }
    /* Invalidate the token; attempts keep the slot alive until they are released. */
    if (g_slots[c].refs == 0)
        memset(&g_slots[c], 0, sizeof g_slots[c]);
    else
        g_slots[c].type = 0xff;
    unlock_slots();
    return PYLOROS_OK;
}
