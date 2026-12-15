package pyloros.it;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import pyloros.AccountKey;
import pyloros.AuthenticationRequest;
import pyloros.AuthenticationResult;
import pyloros.ErrorCode;
import pyloros.NativeLibraries;
import pyloros.Outcome;
import pyloros.Profile;
import pyloros.Prompt;
import pyloros.PylorosException;
import pyloros.RemoteClient;

/**
 * Runs the Java binding against the libpyloros test double through the real
 * JNI bridge. Plain main() so it needs no test framework yet.
 * Args: <native dir> <library file name> <bridge file name>.
 */
public final class MockContractTest {
    private static final List<String> failures = new ArrayList<>();
    private static int passed;

    // Synthetic PEM-shaped bytes; the mock does not parse them.
    private static final AccountKey KEY0 = new AccountKey(Profile.PIV_P256,
            "-----BEGIN PUBLIC KEY-----\nsynthetic-0\n-----END PUBLIC KEY-----\n".getBytes(StandardCharsets.US_ASCII));
    private static final AccountKey KEY1 = new AccountKey(Profile.PIV_P256,
            "-----BEGIN PUBLIC KEY-----\nsynthetic-1\n-----END PUBLIC KEY-----\n".getBytes(StandardCharsets.US_ASCII));
    private static final AccountKey EMV = new AccountKey(Profile.MASTERCARD_CDA,
            "-----BEGIN PUBLIC KEY-----\nsynthetic-cda\n-----END PUBLIC KEY-----\n".getBytes(StandardCharsets.US_ASCII));

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]).toAbsolutePath().normalize();
        Path lib = dir.resolve(args[1]);
        Path bridge = dir.resolve(args[2]);

        if (args.length > 3 && args[3].equals("--expect-abi-reject")) {
            try {
                NativeLibraries.load(lib, sha256(lib), bridge, sha256(bridge));
                System.out.println("ABI-REJECT FAIL: loaded");
                System.exit(1);
            } catch (UnsatisfiedLinkError e) {
                System.out.println("ABI-REJECT OK");
                System.exit(0);
            }
        }

        check("load rejects a wrong digest", () -> {
            expectThrows(SecurityException.class,
                    () -> NativeLibraries.load(lib, "00".repeat(32), bridge, sha256(bridge)));
        });
        check("open before load fails", () -> expectThrows(IllegalStateException.class,
                () -> RemoteClient.open(Path.of("/etc/pyloros/remote.conf"))));
        check("load with verified digests", () -> NativeLibraries.load(lib, sha256(lib), bridge, sha256(bridge)));
        check("repeated load needs the same digests", () -> {
            NativeLibraries.load(lib, sha256(lib), bridge, sha256(bridge));
            NativeLibraries.load(lib, sha256(lib).toUpperCase(java.util.Locale.ROOT), bridge, sha256(bridge));
            expectThrows(IllegalStateException.class,
                    () -> NativeLibraries.load(lib, "11".repeat(32), bridge, sha256(bridge)));
            expectThrows(IllegalStateException.class,
                    () -> NativeLibraries.load(lib, sha256(lib), bridge, "22".repeat(32)));
        });
        check("relative config path", () -> expectCode(ErrorCode.ARGUMENT,
                () -> RemoteClient.open(Path.of("remote.conf"))));
        check("bad config", () -> expectCode(ErrorCode.CONFIG,
                () -> RemoteClient.open(Path.of("/etc/pyloros/bad-ca.conf"))));

        RemoteClient client = RemoteClient.open(Path.of("/etc/pyloros/remote.conf"));

        check("verified with second key, one display", () -> {
            AtomicInteger shown = new AtomicInteger();
            AtomicReference<Prompt> seen = new AtomicReference<>();
            AuthenticationResult r = client.authenticate(req("mock:verify:1", KEY0, KEY1), p -> {
                shown.incrementAndGet();
                seen.set(p);
            });
            expect(r.isVerified(), "verified");
            expect(r.keyIndex().getAsInt() == 1, "key index 1");
            expect(r.profile().orElseThrow() == Profile.PIV_P256, "profile");
            expect(!r.responseBeforeAck(), "no early flag");
            expect(shown.get() == 1, "one display, got " + shown.get());
            expect(seen.get().serverDns().equals("reader.example.test"), "dns");
            expect(seen.get().comparisonCode().equals("7K3M-Q9TZ"), "code");
            expect(!seen.get().toString().contains("7K3M"), "code kept out of toString");
        });
        check("early response denied by default", () -> {
            AuthenticationResult r = client.authenticate(req("mock:early:0", KEY0), p -> {});
            expect(r.outcome() == Outcome.EARLY_RESPONSE && !r.isVerified(), "got " + r);
        });
        check("early response with opt-in", () -> {
            AuthenticationRequest q = AuthenticationRequest.builder().account("mock:early:0")
                    .addKey(KEY0).allowResponseBeforeAck(true).build();
            AuthenticationResult r = client.authenticate(q, p -> {});
            expect(r.isVerified() && r.responseBeforeAck(), "got " + r);
        });
        outcome(client, "mock:wrong-key", Outcome.NOT_VERIFIED, true);
        outcome(client, "mock:reject", Outcome.REJECTED, true);
        outcome(client, "mock:host-denied", Outcome.HOST_DENIED, false);
        outcome(client, "mock:bad-code", Outcome.PROTOCOL_ERROR, false);
        outcome(client, "mock:bad-dns", Outcome.PROTOCOL_ERROR, false);
        outcome(client, "mock:bad-index", Outcome.CONTRACT_ERROR, true);
        outcome(client, "mock:bad-profile", Outcome.CONTRACT_ERROR, true);
        outcome(client, "mock:unknown-flag", Outcome.CONTRACT_ERROR, true);
        outcome(client, "mock:unknown-state", Outcome.CONTRACT_ERROR, false);

        check("token above INT64_MAX is refused and released", () -> expectCode(ErrorCode.INTERNAL,
                () -> client.authenticate(req("mock:big-handle", KEY0), p -> {})));
        check("handler failure cancels without ACK", () -> {
            AuthenticationResult r = client.authenticate(req("mock:verify:0", KEY0), p -> {
                throw new IllegalStateException("display failed");
            });
            expect(r.outcome() == Outcome.DISPLAY_FAILED, "got " + r);
        });
        check("missing handler fails before start", () -> expectThrows(NullPointerException.class,
                () -> client.authenticate(req("mock:verify:0", KEY0), null)));
        check("EMV only with explicit opt-in", () -> {
            expectThrows(IllegalStateException.class,
                    () -> AuthenticationRequest.builder().account("a").addKey(EMV).build());
            AuthenticationRequest q = AuthenticationRequest.builder().account("mock:verify:1")
                    .addKey(KEY0).addKey(EMV)
                    .allowedProfiles(EnumSet.of(Profile.MASTERCARD_CDA)).build();
            AuthenticationResult r = client.authenticate(q, p -> {});
            expect(r.isVerified() && r.profile().orElseThrow() == Profile.MASTERCARD_CDA, "got " + r);
        });
        check("verified key outside the allowed profiles -> CONTRACT_ERROR", () -> {
            // Key 1 (CDA) is enrolled but only PIV is allowed; the mock reports it anyway.
            AuthenticationResult r = client.authenticate(req("mock:outside-mask", KEY0, EMV), p -> {});
            expect(r.outcome() == Outcome.CONTRACT_ERROR && !r.isVerified(), "got " + r);
        });
        check("VERIFIED without a successful ACK -> CONTRACT_ERROR", () -> {
            AtomicInteger shown = new AtomicInteger();
            AuthenticationResult r = client.authenticate(req("mock:unacked", KEY0), p -> shown.incrementAndGet());
            expect(r.outcome() == Outcome.CONTRACT_ERROR && !r.isVerified(), "got " + r);
            expect(shown.get() == 1, "shown once");
        });
        check("interrupted handler cancels without ACK and keeps the flag", () -> {
            AtomicReference<AuthenticationResult> res = new AtomicReference<>();
            AtomicReference<Boolean> flag = new AtomicReference<>();
            Thread t = new Thread(() -> {
                res.set(client.authenticate(req("mock:verify:0", KEY0), p -> {
                    throw new InterruptedException("ui closed");
                }));
                flag.set(Thread.currentThread().isInterrupted());
            });
            t.start();
            t.join(5000);
            expect(res.get() != null && res.get().outcome() == Outcome.CANCELLED, "got " + res.get());
            expect(Boolean.TRUE.equals(flag.get()), "interrupt status kept");
        });
        check("cancel during display wins over the ACK", () -> {
            AtomicReference<AuthenticationResult> res = new AtomicReference<>();
            // "instant" resolves VERIFIED at the ACK, so an ACK after the cancel would win.
            Thread t = new Thread(() -> res.set(client.authenticate(req("mock:instant:0", KEY0),
                    p -> Thread.currentThread().interrupt())));
            t.start();
            t.join(5000);
            expect(res.get() != null && res.get().outcome() == Outcome.CANCELLED, "got " + res.get());
        });
        check("interrupt cancels a hanging attempt", () -> {
            AtomicReference<AuthenticationResult> res = new AtomicReference<>();
            AtomicReference<Boolean> flag = new AtomicReference<>();
            Thread t = new Thread(() -> {
                res.set(client.authenticate(req("mock:hang", KEY0), p -> {}));
                flag.set(Thread.currentThread().isInterrupted());
            });
            t.start();
            Thread.sleep(100);
            t.interrupt();
            t.join(5000);
            expect(res.get() != null && res.get().outcome() == Outcome.CANCELLED, "got " + res.get());
            expect(Boolean.TRUE.equals(flag.get()), "interrupt status kept");
        });

        ExecutorService pool = Executors.newFixedThreadPool(4);
        check("async verified", () -> {
            AuthenticationResult r = client.authenticateAsync(req("mock:verify:0", KEY0), p -> {}, pool)
                    .get(5, TimeUnit.SECONDS);
            expect(r.isVerified(), "got " + r);
        });
        check("async cancel reaches native and releases", () -> {
            try (RemoteClient own = RemoteClient.open(Path.of("/etc/pyloros/remote.conf"))) {
                CompletableFuture<AuthenticationResult> f =
                        own.authenticateAsync(req("mock:hang", KEY0), p -> {}, pool);
                Thread.sleep(50);
                expect(f.cancel(true), "cancelled");
                expectThrows(CancellationException.class, f::join);
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                boolean drained = false;
                while (System.nanoTime() < until && !(drained = own.drain(Duration.ZERO))) {
                    Thread.sleep(20);
                }
                expect(drained, "attempt released after cancel");
            }
        });
        check("parallel attempts are independent", () -> {
            List<CompletableFuture<AuthenticationResult>> fs = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                fs.add(client.authenticateAsync(req("mock:verify:" + (i % 2), KEY0, KEY1), p -> {}, pool));
            }
            for (int i = 0; i < 8; i++) {
                AuthenticationResult r = fs.get(i).get(5, TimeUnit.SECONDS);
                expect(r.isVerified() && r.keyIndex().getAsInt() == i % 2, "attempt " + i + " " + r);
            }
        });
        pool.shutdown();

        check("drain closes to new work", () -> {
            expect(client.drain(Duration.ZERO), "nothing outstanding");
            expectCode(ErrorCode.CLOSED, () -> client.authenticate(req("mock:verify:0", KEY0), p -> {}));
        });
        check("close twice releases once", () -> {
            client.close();
            client.close();
            expectCode(ErrorCode.HANDLE, () -> client.drain(Duration.ZERO));
        });

        System.out.println(passed + " passed, " + failures.size() + " failed");
        failures.forEach(f -> System.out.println("FAIL " + f));
        System.exit(failures.isEmpty() ? 0 : 1);
    }

    private static void outcome(RemoteClient client, String account, Outcome want, boolean showsPrompt) {
        check(account + " -> " + want, () -> {
            AtomicInteger shown = new AtomicInteger();
            AuthenticationResult r = client.authenticate(req(account, KEY0), p -> shown.incrementAndGet());
            expect(r.outcome() == want && !r.isVerified(), "got " + r);
            expect(showsPrompt || shown.get() == 0, "handler must not run, ran " + shown.get());
        });
    }

    private static AuthenticationRequest req(String account, AccountKey... keys) {
        AuthenticationRequest.Builder b = AuthenticationRequest.builder().account(account);
        for (AccountKey k : keys) {
            b.addKey(k);
        }
        return b.build();
    }

    interface Body {
        void run() throws Exception;
    }

    private static void check(String name, Body body) {
        try {
            body.run();
            passed++;
            System.out.println("ok   " + name);
        } catch (Throwable t) {
            failures.add(name + ": " + t);
            System.out.println("FAIL " + name + ": " + t);
        }
    }

    private static void expect(boolean cond, String what) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    private static void expectThrows(Class<? extends Throwable> type, Body body) {
        try {
            body.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) {
                return;
            }
            throw new AssertionError("expected " + type.getSimpleName() + ", got " + t);
        }
        throw new AssertionError("expected " + type.getSimpleName());
    }

    private static void expectCode(ErrorCode code, Body body) {
        try {
            body.run();
        } catch (PylorosException e) {
            if (e.code() == code) {
                return;
            }
            throw new AssertionError("expected " + code + ", got " + e.code());
        } catch (Throwable t) {
            throw new AssertionError("expected " + code + ", got " + t);
        }
        throw new AssertionError("expected " + code);
    }

    private static String sha256(Path p) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));
    }
}
