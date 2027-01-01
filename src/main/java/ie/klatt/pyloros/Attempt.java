package ie.klatt.pyloros;

import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * Drives one native attempt to a terminal state: polls, shows the prompt
 * once, acknowledges it after successful display, and validates the result
 * before reporting it. Package-private; use {@link RemoteClient}.
 * Not final: AttemptTest replaces the native calls.
 */
class Attempt implements AutoCloseable {
    private static final long POLL_MIN_NANOS = 5_000_000L;
    private static final long POLL_MAX_NANOS = 50_000_000L;
    private static final String CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private final NativeHandle handle;
    private final Cleaner.Cleanable cleanable;
    private final List<AccountKey> keys;
    private final int allowedMask;
    private final boolean allowEarly;
    private final long hardLimitNanos;

    Attempt(long token, AuthenticationRequest request) {
        this.handle = new NativeHandle(token, false);
        this.cleanable = NativeHandle.CLEANER.register(this, handle);
        this.keys = request.keys;
        this.allowedMask = Profile.mask(request.allowedProfiles);
        this.allowEarly = request.allowResponseBeforeAck;
        this.hardLimitNanos = request.hardLimitNanos;
    }

    static Attempt start(long client, AuthenticationRequest request) {
        int n = request.keys.size();
        int[] profiles = new int[n];
        byte[][] pems = new byte[n][];
        for (int i = 0; i < n; i++) {
            profiles[i] = request.keys.get(i).profile().bit;
            pems[i] = request.keys.get(i).pem();
        }
        long[] out = new long[1];
        int rc = NativeApi.attemptStart(client, request.timeoutMs, request.account, profiles, pems,
                Profile.mask(request.allowedProfiles), out);
        if (rc != Abi.OK) {
            throw PylorosException.of(rc, "attempt_start");
        }
        return new Attempt(out[0], request);
    }

    int poll(int[] out) {
        return NativeApi.attemptPoll(handle.token(), out);
    }

    int getPrompt(long[] ids, int[] sizes, byte[] dns, byte[] code) {
        return NativeApi.attemptGetPrompt(handle.token(), ids, sizes, dns, code);
    }

    int acknowledge(long promptId) {
        return NativeApi.attemptAck(handle.token(), promptId);
    }

    /** Requests cancellation. Returns false when the attempt had already resolved. */
    boolean cancel() {
        try {
            int rc = NativeApi.attemptCancel(handle.token());
            return rc == Abi.OK;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Runs the attempt to completion on the calling thread.
     *
     * @param cancelled checked between polls; when true the attempt is cancelled
     *                  and the native terminal state decides the race
     */
    AuthenticationResult run(PromptHandler handler, BooleanSupplier cancelled) {
        try {
            return loop(handler, cancelled);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    private AuthenticationResult loop(PromptHandler handler, BooleanSupplier cancelled) {
        long started = System.nanoTime();
        long sleep = POLL_MIN_NANOS;
        long shownId = 0;
        boolean acked = false;
        boolean cancelRequested = false;
        int[] r = new int[4];
        while (true) {
            if (!cancelRequested && cancelled.getAsBoolean()) {
                cancelRequested = true;
                cancel();
            }
            int rc = poll(r);
            if (rc != Abi.OK) {
                throw PylorosException.of(rc, "attempt_poll");
            }
            int state = r[0];
            if (state != Abi.PENDING && state != Abi.PROMPT) {
                return terminal(r, acked);
            }
            if (state == Abi.PROMPT && shownId == 0 && !cancelRequested) {
                Prompt prompt = readPrompt();
                if (prompt == INVALID_PROMPT) {
                    cancel();
                    return AuthenticationResult.failed(Outcome.PROTOCOL_ERROR);
                }
                if (prompt != null) {
                    shownId = prompt.id;
                    try {
                        handler.display(prompt);
                    } catch (InterruptedException e) {
                        // Interrupted while showing: keep the status and cancel, then
                        // let the native terminal state settle the race.
                        Thread.currentThread().interrupt();
                        cancelRequested = true;
                        cancel();
                        continue;
                    } catch (Exception e) {
                        cancel();
                        return AuthenticationResult.failed(Outcome.DISPLAY_FAILED);
                    } catch (Error e) {
                        cancel();
                        throw e;
                    }
                    // A cancel that arrived while the UI was showing wins over the ACK.
                    if (cancelled.getAsBoolean()) {
                        cancelRequested = true;
                        cancel();
                        continue;
                    }
                    int ack = acknowledge(prompt.id);
                    if (ack == Abi.OK) {
                        acked = true;
                    } else if (ack != Abi.E_RESOLVED) {
                        cancel();
                        return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
                    }
                    // E_RESOLVED is not an ACK: keep polling for the terminal state.
                    sleep = POLL_MIN_NANOS;
                    continue;
                }
            }
            if (System.nanoTime() - started > hardLimitNanos) {
                cancel();
                return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
            }
            sleepNanos(sleep);
            sleep = Math.min(sleep * 2, POLL_MAX_NANOS);
        }
    }

    private static void sleepNanos(long nanos) {
        try {
            Thread.sleep(nanos / 1_000_000L, (int) (nanos % 1_000_000L));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static final Prompt INVALID_PROMPT = new Prompt("", "", Duration.ZERO, 0);

    /** Returns the prompt, null when none is readable now, or INVALID_PROMPT. */
    private Prompt readPrompt() {
        long[] ids = new long[2];
        int[] sizes = new int[2];
        byte[] dns = new byte[256];
        byte[] code = new byte[12];
        int rc = getPrompt(ids, sizes, dns, code);
        if (rc == Abi.E_NO_PROMPT || rc == Abi.E_RESOLVED) {
            return null;
        }
        if (rc != Abi.OK) {
            return INVALID_PROMPT;
        }
        int hostSize = sizes[0];
        int codeSize = sizes[1];
        if (ids[0] == 0 || hostSize < 1 || hostSize > 253 || codeSize != 9) {
            return INVALID_PROMPT;
        }
        for (int i = 0; i < hostSize; i++) {
            byte b = dns[i];
            boolean ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9') || b == '.' || b == '-';
            if (!ok) {
                return INVALID_PROMPT;
            }
        }
        for (int i = 0; i < 9; i++) {
            char c = (char) (code[i] & 0xff);
            boolean ok = i == 4 ? c == '-' : CROCKFORD.indexOf(c) >= 0;
            if (!ok) {
                return INVALID_PROMPT;
            }
        }
        return new Prompt(new String(dns, 0, hostSize, StandardCharsets.US_ASCII),
                new String(code, 0, 9, StandardCharsets.US_ASCII),
                Duration.ofMillis(ids[1]), ids[0]);
    }

    /** Validates a terminal snapshot and fails closed on anything unexpected. */
    private AuthenticationResult terminal(int[] r, boolean acked) {
        int state = r[0];
        int keyIndex = r[1];
        int profileBit = r[2];
        int flags = r[3];
        Outcome outcome = Outcome.terminal(state);
        if (outcome == null) {
            return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
        }
        if (outcome != Outcome.VERIFIED) {
            if (keyIndex != Abi.NO_KEY || profileBit != 0 || flags != 0) {
                return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
            }
            return AuthenticationResult.failed(outcome);
        }
        // Success needs a display ACK that this binding saw succeed, whatever the flags.
        if (!acked) {
            return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
        }
        if (keyIndex < 0 || keyIndex >= keys.size() || (flags & ~Abi.KNOWN_RESULT_FLAGS) != 0) {
            return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
        }
        Profile profile = Profile.fromBit(profileBit);
        if (profile == null || profile != keys.get(keyIndex).profile()
                || (allowedMask & profile.bit) == 0) {
            return AuthenticationResult.failed(Outcome.CONTRACT_ERROR);
        }
        boolean early = (flags & Abi.RESULT_RESPONSE_BEFORE_ACK) != 0;
        if (early && !allowEarly) {
            return AuthenticationResult.failed(Outcome.EARLY_RESPONSE);
        }
        return AuthenticationResult.verified(keyIndex, profile, early);
    }

    /** Releases the native attempt once. Never waits for the worker. */
    @Override
    public void close() {
        cleanable.clean();
    }
}
