package ie.klatt.pyloros;

/**
 * Final outcome of one attempt. Only {@link #VERIFIED} establishes the
 * possession factor. The last three values come from this binding, not from
 * the native library.
 */
public enum Outcome {
    VERIFIED(100),
    NOT_VERIFIED(101),
    HOST_DENIED(102),
    REJECTED(103),
    BUSY(104),
    TIMEOUT(105),
    CANCELLED(106),
    UNAVAILABLE(107),
    SIGNING_FAILED(108),
    UNREACHABLE(109),
    TLS_ERROR(110),
    PROTOCOL_MISMATCH(111),
    PROTOCOL_ERROR(112),
    REMOTE_ERROR(113),
    INTERNAL_ERROR(114),
    PROMPT_NOT_SHOWN(115),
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
