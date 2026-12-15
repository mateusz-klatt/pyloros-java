package ie.klatt.pyloros;

/** Values from {@code pyloros/pyloros.h}, ABI 1.0. Kept in one place for review. */
final class Abi {
    private Abi() {}

    static final int VERSION_1_0 = 0x00010000;
    static final int NO_KEY = -1; // UINT32_MAX as a Java int

    static final int OK = 0;
    static final int E_ARGUMENT = -1;
    static final int E_ABI = -2;
    static final int E_HANDLE = -3;
    static final int E_CONFIG = -4;
    static final int E_KEY = -5;
    static final int E_CAPACITY = -6;
    static final int E_NO_PROMPT = -7;
    static final int E_PROMPT_ID = -8;
    static final int E_RESOLVED = -9;
    static final int E_INTERNAL = -10;
    static final int E_DRAIN_TIMEOUT = -11;
    static final int E_CLOSED = -12;
    static final int E_POLICY = -13;

    static final int INVALID = 0;
    static final int PENDING = 1;
    static final int PROMPT = 2;
    static final int VERIFIED = 100;
    static final int PROFILE_DENIED = 116;

    static final int RESULT_RESPONSE_BEFORE_ACK = 1;
    static final int KNOWN_RESULT_FLAGS = RESULT_RESPONSE_BEFORE_ACK;
}
