package ie.klatt.pyloros;

import java.lang.ref.Cleaner;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A native token and its single release operation. It holds no reference to
 * its owner, so a Cleaner registered on the owner can still collect it.
 * Explicit close and the Cleaner share {@link #run()}, which releases once.
 * The Cleaner only ever releases: client_close is never called from here.
 */
final class NativeHandle implements Runnable {
    static final Cleaner CLEANER = Cleaner.create();

    private final long token;
    private final boolean client;
    private final AtomicBoolean released = new AtomicBoolean();

    NativeHandle(long token, boolean client) {
        if (token <= 0) {
            throw new IllegalArgumentException("invalid token");
        }
        this.token = token;
        this.client = client;
    }

    /** The token for a native call; the native side rejects it once released. */
    long token() {
        return token;
    }

    boolean isReleased() {
        return released.get();
    }

    @Override
    public void run() {
        if (released.compareAndSet(false, true)) {
            if (client) {
                NativeApi.clientRelease(token);
            } else {
                NativeApi.attemptRelease(token);
            }
        }
    }
}
