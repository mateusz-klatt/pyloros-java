package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The binding against the libpyloros test double, through the real JNI
 * bridge. The account field selects the mock's scenario ("mock:<name>[:key]").
 * All key material is synthetic.
 */
@Tag("mock")
class ContractTest {
    private static final AccountKey KEY0 = key(Profile.PIV_P256, "synthetic-0");
    private static final AccountKey KEY1 = key(Profile.PIV_P256, "synthetic-1");
    private static final AccountKey EMV = key(Profile.MASTERCARD_CDA, "synthetic-cda");

    private static Path config;
    private static RemoteClient client;
    private static ExecutorService pool;

    @BeforeAll
    static void open() throws Exception {
        TestNatives.load();
        config = TestNatives.dir().resolve("remote.conf");
        client = RemoteClient.open(config);
        pool = Executors.newFixedThreadPool(4);
    }

    @AfterAll
    static void close() {
        if (pool != null) {
            pool.shutdownNow();
        }
        if (client != null) {
            client.close();
        }
    }

    private static AccountKey key(Profile p, String label) {
        return new AccountKey(p, ("-----BEGIN PUBLIC KEY-----\n" + label + "\n-----END PUBLIC KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII));
    }

    private static AuthenticationRequest req(String account, AccountKey... keys) {
        AuthenticationRequest.Builder b = AuthenticationRequest.builder().account(account);
        for (AccountKey k : keys) {
            b.addKey(k);
        }
        return b.build();
    }

    private static void assertCode(ErrorCode code, Executable body) {
        PylorosException e = assertThrows(PylorosException.class, body);
        assertEquals(code, e.code());
    }

    @Test
    void repeatedLoadNeedsTheSameDigests() throws Exception {
        Path lib = TestNatives.library();
        Path bridge = TestNatives.bridge();
        NativeLibraries.load(lib, TestNatives.sha256(lib).toUpperCase(Locale.ROOT), bridge,
                TestNatives.sha256(bridge));
        assertThrows(IllegalStateException.class,
                () -> NativeLibraries.load(lib, "11".repeat(32), bridge, TestNatives.sha256(bridge)));
        assertThrows(IllegalStateException.class,
                () -> NativeLibraries.load(lib, TestNatives.sha256(lib), bridge, "22".repeat(32)));
    }

    @Test
    void repeatedLoadRejectsChangedPathsEvenWithTheOriginalDigests() throws Exception {
        Path lib = TestNatives.library();
        Path bridge = TestNatives.bridge();
        String libDigest = TestNatives.sha256(lib);
        String bridgeDigest = TestNatives.sha256(bridge);
        assertThrows(IllegalStateException.class, () -> NativeLibraries.load(
                lib.resolveSibling("other-library"), libDigest, bridge, bridgeDigest));
        assertThrows(IllegalStateException.class, () -> NativeLibraries.load(
                lib, libDigest, bridge.resolveSibling("other-bridge"), bridgeDigest));
    }

    @Test
    void relativeConfigPathIsAnArgumentError() {
        assertCode(ErrorCode.ARGUMENT, () -> RemoteClient.open(Path.of("remote.conf")));
    }

    @Test
    void unsafeConfigIsAConfigError() {
        assertCode(ErrorCode.CONFIG, () -> RemoteClient.open(config.resolveSibling("bad-ca.conf")));
    }

    @Test
    void verifiedWithSecondKeyAfterOneDisplay() {
        AtomicInteger shown = new AtomicInteger();
        AtomicReference<Prompt> seen = new AtomicReference<>();
        AuthenticationResult r = client.authenticate(req("mock:verify:1", KEY0, KEY1), p -> {
            shown.incrementAndGet();
            seen.set(p);
        });
        assertTrue(r.isVerified(), r::toString);
        assertEquals(1, r.keyIndex().getAsInt());
        assertEquals(Profile.PIV_P256, r.profile().orElseThrow());
        assertFalse(r.responseBeforeAck());
        assertEquals(1, shown.get());
        assertEquals("reader.example.test", seen.get().serverDns());
        assertEquals("7K3M-Q9TZ", seen.get().comparisonCode());
        assertFalse(seen.get().toString().contains("7K3M"), "code kept out of toString");
    }

    @Test
    void earlyResponseIsDeniedByDefault() {
        AuthenticationResult r = client.authenticate(req("mock:early:0", KEY0), p -> {});
        assertEquals(Outcome.EARLY_RESPONSE, r.outcome());
        assertFalse(r.isVerified());
    }

    @Test
    void earlyResponseWithOptIn() {
        AuthenticationRequest q = AuthenticationRequest.builder().account("mock:early:0")
                .addKey(KEY0).allowResponseBeforeAck(true).build();
        AuthenticationResult r = client.authenticate(q, p -> {});
        assertTrue(r.isVerified() && r.responseBeforeAck(), r::toString);
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
        "mock:wrong-key,     NOT_VERIFIED,   true",
        "mock:reject,        REJECTED,       true",
        "mock:host-denied,   HOST_DENIED,    false",
        "mock:bad-code,      PROTOCOL_ERROR, false",
        "mock:bad-dns,       PROTOCOL_ERROR, false",
        "mock:bad-index,     CONTRACT_ERROR, true",
        "mock:bad-profile,   CONTRACT_ERROR, true",
        "mock:unknown-flag,  CONTRACT_ERROR, true",
        "mock:unknown-state, CONTRACT_ERROR, false",
        "mock:unacked,       CONTRACT_ERROR, true",
        "mock:prompt-error,  PROTOCOL_ERROR, false",
        "mock:code-size,     PROTOCOL_ERROR, false",
        "mock:long-host,     PROTOCOL_ERROR, false",
        "mock:huge-host,     PROTOCOL_ERROR, false",
        "mock:huge-code,     PROTOCOL_ERROR, false",
        "mock:zero-id,       PROTOCOL_ERROR, false",
        "mock:ack-mismatch,  CONTRACT_ERROR, true",
        "mock:dirty-failure, CONTRACT_ERROR, true",
        "mock:prompt-gone:0, VERIFIED,       true",
    })
    void failsClosed(String account, Outcome want, boolean showsPrompt) {
        AtomicInteger shown = new AtomicInteger();
        AuthenticationResult r = client.authenticate(req(account, KEY0), p -> shown.incrementAndGet());
        assertEquals(want, r.outcome());
        assertEquals(want == Outcome.VERIFIED, r.isVerified());
        assertEquals(showsPrompt ? 1 : 0, shown.get(), "prompt displays");
    }

    @Test
    void verifiedKeyOutsideTheAllowedProfilesIsAContractError() {
        // Key 1 (CDA) is enrolled but only PIV is allowed; the mock reports it anyway.
        AuthenticationResult r = client.authenticate(req("mock:outside-mask", KEY0, EMV), p -> {});
        assertEquals(Outcome.CONTRACT_ERROR, r.outcome());
    }

    @Test
    void pollFailureIsReportedAsAnException() {
        assertCode(ErrorCode.INTERNAL, () -> client.authenticate(req("mock:poll-error", KEY0), p -> {}));
    }

    @Test
    void managedHardLimitCancelsAnAttemptThatNeverResolves() {
        AuthenticationRequest r = AuthenticationRequest.builder().account("mock:hang").addKey(KEY0)
                .hardLimitForTest(Duration.ofMillis(200)).build();
        assertEquals(Outcome.CONTRACT_ERROR, client.authenticate(r, p -> {}).outcome());
    }

    @Test
    void errorFromTheHandlerCancelsAndPropagates() {
        try (RemoteClient own = RemoteClient.open(config)) {
            Error boom = new Error("ui crashed");
            Error seen = assertThrows(Error.class, () -> own.authenticate(req("mock:instant:0", KEY0), p -> {
                throw boom;
            }));
            assertEquals(boom, seen);
            assertTrue(own.drain(Duration.ZERO), "attempt released");
        }
    }

    @Test
    void asyncHandlerErrorCompletesTheFutureExceptionally() {
        CompletableFuture<AuthenticationResult> f = client.authenticateAsync(req("mock:instant:0", KEY0),
                p -> {
                    throw new Error("ui crashed");
                }, pool);
        java.util.concurrent.ExecutionException e = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> f.get(5, TimeUnit.SECONDS));
        assertEquals("ui crashed", e.getCause().getMessage());
    }

    @Test
    void rejectedExecutorReleasesTheAttempt() {
        try (RemoteClient own = RemoteClient.open(config)) {
            assertThrows(java.util.concurrent.RejectedExecutionException.class,
                    () -> own.authenticateAsync(req("mock:hang", KEY0), p -> {}, r -> {
                        throw new java.util.concurrent.RejectedExecutionException("full");
                    }));
            assertTrue(own.drain(Duration.ZERO), "attempt released");
        }
    }

    @Test
    void tokenAboveInt64MaxIsRefused() {
        assertCode(ErrorCode.INTERNAL, () -> client.authenticate(req("mock:big-handle", KEY0), p -> {}));
    }

    @Test
    void handlerFailureCancelsWithoutAck() {
        AuthenticationResult r = client.authenticate(req("mock:instant:0", KEY0), p -> {
            throw new IllegalStateException("display failed");
        });
        assertEquals(Outcome.DISPLAY_FAILED, r.outcome());
    }

    @Test
    void missingHandlerFailsBeforeStart() {
        assertThrows(NullPointerException.class, () -> client.authenticate(req("mock:verify:0", KEY0), null));
    }

    @Test
    void emvNeedsExplicitOptIn() {
        assertThrows(IllegalStateException.class,
                () -> AuthenticationRequest.builder().account("a").addKey(EMV).build());
        AuthenticationRequest q = AuthenticationRequest.builder().account("mock:verify:1")
                .addKey(KEY0).addKey(EMV).allowedProfiles(EnumSet.of(Profile.MASTERCARD_CDA)).build();
        AuthenticationResult r = client.authenticate(q, p -> {});
        assertTrue(r.isVerified(), r::toString);
        assertEquals(Profile.MASTERCARD_CDA, r.profile().orElseThrow());
    }

    private static AuthenticationResult onThread(AuthenticationRequest q, PromptHandler h,
                                                 AtomicReference<Boolean> interrupted,
                                                 long interruptAfterMs) throws InterruptedException {
        AtomicReference<AuthenticationResult> res = new AtomicReference<>();
        Thread t = new Thread(() -> {
            res.set(client.authenticate(q, h));
            interrupted.set(Thread.currentThread().isInterrupted());
        });
        t.start();
        if (interruptAfterMs >= 0) {
            Thread.sleep(interruptAfterMs);
            t.interrupt();
        }
        t.join(5000);
        assertNotNull(res.get(), "attempt finished");
        return res.get();
    }

    @Test
    void interruptCancelsAHangingAttempt() throws Exception {
        AtomicReference<Boolean> flag = new AtomicReference<>();
        AuthenticationResult r = onThread(req("mock:hang", KEY0), p -> {}, flag, 100);
        assertEquals(Outcome.CANCELLED, r.outcome());
        assertEquals(Boolean.TRUE, flag.get(), "interrupt status kept");
    }

    @Test
    void interruptedHandlerCancelsWithoutAck() throws Exception {
        AtomicReference<Boolean> flag = new AtomicReference<>();
        AuthenticationResult r = onThread(req("mock:instant:0", KEY0), p -> {
            throw new InterruptedException("ui closed");
        }, flag, -1);
        assertEquals(Outcome.CANCELLED, r.outcome());
        assertEquals(Boolean.TRUE, flag.get(), "interrupt status kept");
    }

    @Test
    void cancelDuringDisplayWinsOverTheAck() throws Exception {
        // "instant" resolves VERIFIED at the ACK, so an ACK after the cancel would win.
        AtomicReference<Boolean> flag = new AtomicReference<>();
        AuthenticationResult r = onThread(req("mock:instant:0", KEY0),
                p -> Thread.currentThread().interrupt(), flag, -1);
        assertEquals(Outcome.CANCELLED, r.outcome());
    }

    @Test
    void asyncInterruptDuringDisplayWinsOverTheAck() throws Exception {
        AuthenticationResult result = client.authenticateAsync(req("mock:instant:0", KEY0),
                p -> Thread.currentThread().interrupt(), pool).get(5, TimeUnit.SECONDS);
        assertEquals(Outcome.CANCELLED, result.outcome());
    }

    @Test
    void asyncVerified() throws Exception {
        AuthenticationResult r = client.authenticateAsync(req("mock:verify:0", KEY0), p -> {}, pool)
                .get(5, TimeUnit.SECONDS);
        assertTrue(r.isVerified(), r::toString);
    }

    @Test
    void asyncCancelReachesNativeAndReleases() throws Exception {
        try (RemoteClient own = RemoteClient.open(config)) {
            CompletableFuture<AuthenticationResult> f =
                    own.authenticateAsync(req("mock:hang", KEY0), p -> {}, pool);
            Thread.sleep(50);
            assertTrue(f.cancel(true));
            assertThrows(CancellationException.class, f::join);
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            boolean drained = false;
            while (System.nanoTime() < until && !(drained = own.drain(Duration.ZERO))) {
                Thread.sleep(20);
            }
            assertTrue(drained, "attempt released after cancel");
        }
    }

    @Test
    void parallelAttemptsAreIndependent() throws Exception {
        List<CompletableFuture<AuthenticationResult>> fs = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            fs.add(client.authenticateAsync(req("mock:verify:" + (i % 2), KEY0, KEY1), p -> {}, pool));
        }
        for (int i = 0; i < 8; i++) {
            AuthenticationResult r = fs.get(i).get(5, TimeUnit.SECONDS);
            assertTrue(r.isVerified(), r::toString);
            assertEquals(i % 2, r.keyIndex().getAsInt());
        }
    }

    @Test
    void everyFinishedAttemptIsReleasedAndDrainClosesToNewWork() throws Exception {
        try (RemoteClient own = RemoteClient.open(config)) {
            for (String account : List.of("mock:verify:0", "mock:wrong-key", "mock:bad-code",
                    "mock:unacked", "mock:host-denied")) {
                own.authenticate(req(account, KEY0), p -> {});
            }
            assertCode(ErrorCode.INTERNAL, () -> own.authenticate(req("mock:big-handle", KEY0), p -> {}));
            own.authenticate(req("mock:verify:0", KEY0), p -> {
                throw new IllegalStateException("display failed");
            });
            assertTrue(own.drain(Duration.ZERO), "nothing outstanding");
            assertCode(ErrorCode.CLOSED, () -> own.authenticate(req("mock:verify:0", KEY0), p -> {}));
        }
    }

    @Test
    void closeTwiceReleasesOnce() {
        RemoteClient own = RemoteClient.open(config);
        own.close();
        own.close();
        assertCode(ErrorCode.HANDLE, () -> own.drain(Duration.ZERO));
    }
}
