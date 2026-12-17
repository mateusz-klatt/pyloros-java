package ie.klatt.pyloros;

/** Call failures ({@code PYLOROS_E_*}). None of them is an authentication decision. */
public enum ErrorCode {
    /** Invalid call argument. */
    ARGUMENT(Abi.E_ARGUMENT),
    /** Native library ABI version mismatch. */
    ABI(Abi.E_ABI),
    /** Invalid or closed native handle. */
    HANDLE(Abi.E_HANDLE),
    /** Configuration file missing, malformed, or rejected by integrity checks. */
    CONFIG(Abi.E_CONFIG),
    /** Invalid public key material or key parameters. */
    KEY(Abi.E_KEY),
    /** Concurrent attempt capacity limit reached. */
    CAPACITY(Abi.E_CAPACITY),
    /** No prompt is currently available to read. */
    NO_PROMPT(Abi.E_NO_PROMPT),
    /** Prompt identifier does not match the active attempt prompt. */
    PROMPT_ID(Abi.E_PROMPT_ID),
    /** Attempt has already reached a terminal state. */
    RESOLVED(Abi.E_RESOLVED),
    /** Internal native library failure. */
    INTERNAL(Abi.E_INTERNAL),
    /** Client drain timed out with attempts still active. */
    DRAIN_TIMEOUT(Abi.E_DRAIN_TIMEOUT),
    /** Client handle is already closed or draining. */
    CLOSED(Abi.E_CLOSED),
    /** Request violates native security policy. */
    POLICY(Abi.E_POLICY),
    /** A return code this binding does not know. */
    UNKNOWN(Integer.MIN_VALUE);

    final int rc;

    ErrorCode(int rc) {
        this.rc = rc;
    }

    static ErrorCode of(int rc) {
        for (ErrorCode c : values()) {
            if (c.rc == rc) {
                return c;
            }
        }
        return UNKNOWN;
    }
}
