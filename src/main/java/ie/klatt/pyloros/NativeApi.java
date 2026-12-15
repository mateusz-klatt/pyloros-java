package ie.klatt.pyloros;

/**
 * Raw JNI entry points. Bound by {@code RegisterNatives} in the bridge's
 * {@code JNI_OnLoad}. On POSIX {@code JNI_OnLoad} checks the ABI version
 * immediately; on Windows {@link #loadCore} verifies the bridge and core
 * before binding the core function table and checking the ABI. Every method
 * returns a {@code pyloros_rc_t} (except {@link #abiVersion} and
 * {@link #loadCore}). Handles are positive {@code long} tokens.
 * Package-private: only {@link NativeLibraries}, {@link RemoteClient} and
 * {@link Attempt} call these.
 */
final class NativeApi {
    private NativeApi() {}

    /**
     * Windows only: verifies the loaded bridge's raw ACL/identity and
     * independently verifies, hashes, loads ({@code LOAD_LIBRARY_SEARCH_SYSTEM32}),
     * identity-checks, binds, and ABI-checks {@code pyloros.dll}.
     * Returns {@code 0} on success or a negative {@code PYLOROS_WIN_ERR_*} code.
     */
    static native int loadCore(String bridgePath, String corePath, byte[] coreSha256);

    static native int abiVersion();

    static native int clientOpen(byte[] pathUtf8, long[] outClient);

    static native int attemptStart(long client, int timeoutMs, byte[] accountUtf8,
                                   int[] keyProfiles, byte[][] keyPems, int allowedProfiles,
                                   long[] outAttempt);

    /** out = {state, keyIndex, profile, flags}. */
    static native int attemptPoll(long attempt, int[] out);

    /** ids = {promptId, remainingMs}; sizes = {hostSize, codeSize}; dns[256]; code[12]. */
    static native int attemptGetPrompt(long attempt, long[] ids, int[] sizes, byte[] dns,
                                       byte[] code);

    static native int attemptAck(long attempt, long promptId);

    static native int attemptCancel(long attempt);

    static native int attemptRelease(long attempt);

    static native int clientClose(long client, int maxWaitMs);

    static native int clientRelease(long client);
}
