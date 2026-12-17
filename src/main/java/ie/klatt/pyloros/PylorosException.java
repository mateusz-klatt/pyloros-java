package ie.klatt.pyloros;

/** A failed library call. The message is a stable category, never provider text. */
public final class PylorosException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    /**
     * Stable native error category.
     *
     * @serial the stable error category for this failure
     */
    private final ErrorCode code;

    PylorosException(ErrorCode code, String operation) {
        super(operation + ": " + code);
        this.code = code;
    }

    static PylorosException of(int rc, String operation) {
        return new PylorosException(ErrorCode.of(rc), operation);
    }

    /**
     * Returns the stable error code for this failure.
     *
     * @return the error code
     */
    public ErrorCode code() {
        return code;
    }
}
