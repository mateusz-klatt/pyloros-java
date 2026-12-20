package ie.klatt.pyloros;

import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

/**
 * A remote mTLS client for one application identity. Open it once at service
 * start-up: opening may block on local file I/O. Each authentication creates
 * a fresh challenge and verifies the proof locally against the request's key
 * snapshot. Call {@link NativeLibraries#load} before the first use.
 */
public final class RemoteClient implements AutoCloseable {
    private final NativeHandle handle;
    private final Cleaner.Cleanable cleanable;

    private RemoteClient(long token) {
        this.handle = new NativeHandle(token, true);
        this.cleanable = NativeHandle.CLEANER.register(this, handle);
    }

    /**
     * Opens a client from an absolute {@code remote.conf} path.
     *
     * @param config absolute path to {@code remote.conf}
     * @return an open remote client
     */
    public static RemoteClient open(Path config) {
        NativeLibraries.requireLoaded();
        Objects.requireNonNull(config, "config");
        if (!config.isAbsolute()) {
            throw new PylorosException(ErrorCode.ARGUMENT, "client_open_remote");
        }
        byte[] path = config.toString().getBytes(StandardCharsets.UTF_8);
        long[] out = new long[1];
        int rc = NativeApi.clientOpen(path, out);
        if (rc != Abi.OK) {
            throw PylorosException.of(rc, "client_open_remote");
        }
        return new RemoteClient(out[0]);
    }

    /**
     * Runs one attempt on the calling thread. Interrupting the thread cancels
     * the attempt; the native terminal state decides a race with completion,
     * and the interrupt status is kept.
     *
     * @param request authentication inputs and key snapshot
     * @param handler callback invoked to display the verified prompt
     * @return terminal authentication result
     */
    public AuthenticationResult authenticate(AuthenticationRequest request, PromptHandler handler) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(handler, "handler");
        try (Attempt attempt = start(request)) {
            return attempt.run(handler, () -> Thread.currentThread().isInterrupted());
        }
    }

    /**
     * Starts an attempt now and drives it on {@code executor}, which also calls
     * the prompt handler. Cancelling the future or interrupting the executor
     * thread requests cancellation of the native attempt. An interrupt observed
     * while displaying the prompt prevents the acknowledgement.
     * Input and capacity errors are thrown here, before any network work.
     *
     * @param request  authentication inputs and key snapshot
     * @param handler  callback invoked to display the verified prompt
     * @param executor executor used to poll the attempt and invoke {@code handler}
     * @return future completing with the terminal authentication result
     */
    public CompletableFuture<AuthenticationResult> authenticateAsync(
            AuthenticationRequest request, PromptHandler handler, Executor executor) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(handler, "handler");
        Objects.requireNonNull(executor, "executor");
        Attempt attempt = start(request);
        CompletableFuture<AuthenticationResult> future = new CompletableFuture<>();
        future.whenComplete((r, e) -> {
            if (future.isCancelled()) {
                attempt.cancel();
            }
        });
        try {
            executor.execute(() -> {
                try (attempt) {
                    future.complete(attempt.run(handler,
                            () -> future.isCancelled() || Thread.currentThread().isInterrupted()));
                } catch (Throwable t) {
                    future.completeExceptionally(t);
                }
            });
        } catch (RejectedExecutionException e) {
            attempt.close();
            throw e;
        }
        return future;
    }

    private Attempt start(AuthenticationRequest request) {
        try {
            return Attempt.start(handle.token(), request);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Stops new attempts and waits up to {@code maxWait} for outstanding ones.
     * Returns false if work remains; calling again later is safe. Never call
     * this from a finalizer or Cleaner.
     *
     * @param maxWait maximum time to wait for active attempts to finish
     * @return {@code true} if all attempts drained within {@code maxWait}, {@code false} otherwise
     */
    public boolean drain(Duration maxWait) {
        Objects.requireNonNull(maxWait, "maxWait");
        long ms = Math.min(Math.max(maxWait.toMillis(), 0), Integer.MAX_VALUE);
        try {
            int rc = NativeApi.clientClose(handle.token(), (int) ms);
            if (rc == Abi.E_DRAIN_TIMEOUT) {
                return false;
            }
            if (rc != Abi.OK) {
                throw PylorosException.of(rc, "client_close");
            }
            return true;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Releases the client handle without waiting. Attempts already started
     * keep their own reference and finish independently.
     */
    @Override
    public void close() {
        cleanable.clean();
    }
}
