package ie.klatt.pyloros;

/** Call failures ({@code PYLOROS_E_*}). None of them is an authentication decision. */
public enum ErrorCode {
    ARGUMENT(Abi.E_ARGUMENT),
    ABI(Abi.E_ABI),
    HANDLE(Abi.E_HANDLE),
    CONFIG(Abi.E_CONFIG),
    KEY(Abi.E_KEY),
    CAPACITY(Abi.E_CAPACITY),
    NO_PROMPT(Abi.E_NO_PROMPT),
    PROMPT_ID(Abi.E_PROMPT_ID),
    RESOLVED(Abi.E_RESOLVED),
    INTERNAL(Abi.E_INTERNAL),
    DRAIN_TIMEOUT(Abi.E_DRAIN_TIMEOUT),
    CLOSED(Abi.E_CLOSED),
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
