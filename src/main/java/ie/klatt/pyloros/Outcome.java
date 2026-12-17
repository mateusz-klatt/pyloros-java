package ie.klatt.pyloros;

/**
 * Final outcome of one attempt. Only {@link #VERIFIED} establishes the
 * possession factor. The last three values come from this binding, not from
 * the native library.
 */
public enum Outcome {
    /** Cryptographic proof verified against a trusted key after display acknowledgement. */
    VERIFIED(100),
    /** Cryptographic proof failed verification. */
    NOT_VERIFIED(101),
    /** Reader host denied the client request. */
    HOST_DENIED(102),
    /** User explicitly rejected the approval prompt. */
    REJECTED(103),
    /** Remote reader is busy with another attempt. */
    BUSY(104),
    /** Attempt timed out before completion. */
    TIMEOUT(105),
    /** Attempt was cancelled before completion. */
    CANCELLED(106),
    /** No compatible reader or token was available. */
    UNAVAILABLE(107),
    /** Token signing operation failed. */
    SIGNING_FAILED(108),
    /** Remote reader proxy could not be reached. */
    UNREACHABLE(109),
    /** Mutual TLS handshake or peer verification failed. */
    TLS_ERROR(110),
    /** Remote proxy protocol version is incompatible. */
    PROTOCOL_MISMATCH(111),
    /** Remote proxy violated the wire protocol. */
    PROTOCOL_ERROR(112),
    /** Remote proxy reported an operational error. */
    REMOTE_ERROR(113),
    /** Internal native client error occurred during the attempt. */
    INTERNAL_ERROR(114),
    /** Attempt completed without a valid prompt display acknowledgement. */
    PROMPT_NOT_SHOWN(115),
    /** Presented token profile was not permitted for the request. */
    PROFILE_DENIED(116),
    /** The proof arrived before the display ACK and the application did not opt in. */
    EARLY_RESPONSE(-1),
    /** The prompt handler threw; the attempt was cancelled without an ACK. */
    DISPLAY_FAILED(-2),
    /** The native result broke the contract (unknown state, bad index, profile or flag). */
    CONTRACT_ERROR(-3);

    final int state;

    Outcome(int state) {
        this.state = state;
    }

    static Outcome terminal(int state) {
        if (state < 100) {
            return null;
        }
        for (Outcome o : values()) {
            if (o.state == state) {
                return o;
            }
        }
        return null;
    }
}
