package ie.klatt.pyloros.example;

import ie.klatt.pyloros.AccountKey;
import ie.klatt.pyloros.AuthenticationRequest;
import ie.klatt.pyloros.AuthenticationResult;
import ie.klatt.pyloros.NativeLibraries;
import ie.klatt.pyloros.Outcome;
import ie.klatt.pyloros.Profile;
import ie.klatt.pyloros.Prompt;
import ie.klatt.pyloros.PylorosException;
import ie.klatt.pyloros.RemoteClient;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Console demonstration for {@code pyloros-java} using strictly the public
 * {@code ie.klatt.pyloros} SDK API.
 *
 * <p>Supports two mutually exclusive modes:
 * <ul>
 *   <li><b>Real mode</b> (default): authenticates against a live {@code pylorosctl serve-proxy}
 *       endpoint configured in {@code remote.conf}, verifying the proof locally against
 *       caller-supplied public key PEM files. Real mode <em>never</em> falls back to
 *       simulation on error.</li>
 *   <li><b>Simulation mode</b> ({@code --demo}): starts an ephemeral loopback TLS 1.3 v3
 *       reader stub with throwaway P-256 credentials in a private {@code 0700} temporary
 *       directory deleted unconditionally on exit, clearly labeling all output as a
 *       no-hardware simulation.</li>
 * </ul>
 */
public final class PylorosConsoleDemo {
    public static final int EXIT_VERIFIED = 0;
    public static final int EXIT_USAGE = 2;
    public static final int EXIT_REJECTED = 3;
    public static final int EXIT_NOT_VERIFIED = 4;
    public static final int EXIT_TIMEOUT = 5;
    public static final int EXIT_CANCELLED = 6;
    public static final int EXIT_EARLY_RESPONSE = 7;
    public static final int EXIT_POLICY_OR_DISPLAY = 8;
    public static final int EXIT_READER_OR_TRANSPORT = 9;
    public static final int EXIT_CLIENT_ERROR = 10;

    private PylorosConsoleDemo() {}

    public static void main(String[] args) {
        PrintWriter out = new PrintWriter(
                new OutputStreamWriter(System.out, StandardCharsets.UTF_8), false);
        PrintWriter err = new PrintWriter(
                new OutputStreamWriter(System.err, StandardCharsets.UTF_8), false);
        int code = run(args, out, err);
        out.flush();
        err.flush();
        System.exit(code);
    }

    public static int run(String[] args, PrintWriter out, PrintWriter err) {
        return run(args, System.getenv(), out, err);
    }

    public static int run(String[] args, Map<String, String> env, PrintWriter out, PrintWriter err) {
        Objects.requireNonNull(args, "args");
        Objects.requireNonNull(env, "env");
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");

        CliOptions opts;
        try {
            opts = CliOptions.parse(args, env);
        } catch (IllegalArgumentException e) {
            err.println("Usage error: " + e.getMessage());
            err.println("Run with --help for options and exit codes.");
            err.flush();
            return EXIT_USAGE;
        }
        if (opts.help) {
            printHelp(out);
            out.flush();
            return EXIT_VERIFIED;
        }

        try {
            NativeLibraries.load(opts.library, opts.librarySha256, opts.bridge, opts.bridgeSha256);
        } catch (SecurityException | UnsatisfiedLinkError | IllegalArgumentException
                 | IllegalStateException e) {
            err.println("Native library verification failed: " + e.getMessage());
            err.flush();
            return EXIT_CLIENT_ERROR;
        }

        if (opts.demo) {
            return executeDemo(opts, out, err);
        }
        return executeReal(opts, out, err);
    }

    private static int executeReal(CliOptions opts, PrintWriter out, PrintWriter err) {
        try {
            List<AccountKey> keys = loadKeyFiles(opts.keySpecs);
            if (opts.allowedProfiles.contains(Profile.MASTERCARD_CDA)
                    || opts.allowedProfiles.contains(Profile.VISA_FDDA)) {
                err.println("Notice: EMV profiles are enabled; production applications must verify "
                        + "the account password first and enforce persistent per-account lockout.");
                err.flush();
            }
            AuthenticationRequest request = buildRequest(
                    opts.account, keys, opts.allowedProfiles, opts.timeoutMs, opts.allowEarlyResponse);
            AuthenticationResult result = runWithShutdownCancel(
                    opts.config, request, out, false, null);
            return reportResult(result, false, out, err);
        } catch (PylorosException e) {
            err.println("Pyloros client error [" + e.code() + "]: " + e.getMessage());
            err.flush();
            return EXIT_CLIENT_ERROR;
        } catch (IOException | IllegalArgumentException | IllegalStateException e) {
            err.println("Client configuration error: " + e.getMessage());
            err.flush();
            return EXIT_CLIENT_ERROR;
        }
    }

    private static int executeDemo(CliOptions opts, PrintWriter out, PrintWriter err) {
        out.println(DemoSimulation.BANNER);
        out.flush();
        DemoSimulation.Scenario scenario = DemoSimulation.Scenario.parse(opts.demoScenario);
        boolean autoCancel = opts.demoScenario.equalsIgnoreCase("cancel");
        int effectiveTimeout = opts.timeoutMs > 0
                ? opts.timeoutMs
                : (opts.demoScenario.equalsIgnoreCase("timeout") ? 400 : 0);

        try (DemoSimulation sim = DemoSimulation.start(scenario, effectiveTimeout)) {
            AuthenticationRequest request = buildRequest(
                    opts.account != null ? opts.account : "demo-session",
                    sim.enrolledKeys(),
                    Profile.defaults(),
                    effectiveTimeout,
                    false);
            Thread caller = Thread.currentThread();
            Runnable afterFlush = () -> {
                sim.onPromptFlushed();
                if (autoCancel) {
                    caller.interrupt();
                }
            };
            AuthenticationResult result;
            try {
                result = runWithShutdownCancel(sim.configPath(), request, out, true, afterFlush);
            } finally {
                if (autoCancel) {
                    // Clear the synthetic demo interrupt so cleanup can join threads cleanly.
                    Thread.interrupted();
                }
            }
            if (result.isVerified()) {
                // Verify synthetic server health only on exit 0 so rejection/timeout keep their exit codes.
                sim.verifyServerHealthy();
            }
            return reportResult(result, true, out, err);
        } catch (PylorosException e) {
            err.println(DemoSimulation.BANNER);
            err.println("Pyloros simulation client error [" + e.code() + "]: " + e.getMessage());
            err.flush();
            return EXIT_CLIENT_ERROR;
        } catch (Exception e) {
            err.println(DemoSimulation.BANNER);
            err.println("Simulation setup error: " + e.getMessage());
            err.flush();
            return EXIT_CLIENT_ERROR;
        }
    }

    private static AuthenticationRequest buildRequest(String account, List<AccountKey> keys,
                                                      Set<Profile> allowedProfiles, int timeoutMs,
                                                      boolean allowEarlyResponse) {
        AuthenticationRequest.Builder builder = AuthenticationRequest.builder()
                .account(account)
                .keys(keys)
                .allowedProfiles(allowedProfiles)
                .allowResponseBeforeAck(allowEarlyResponse);
        if (timeoutMs > 0) {
            builder.timeout(Duration.ofMillis(timeoutMs));
        }
        return builder.build();
    }

    private static AuthenticationResult runWithShutdownCancel(
            Path configPath, AuthenticationRequest request, PrintWriter out,
            boolean demoMode, Runnable afterFlushHook) {
        Thread caller = Thread.currentThread();
        Thread shutdownHook = new Thread(caller::interrupt, "pyloros-demo-cancel-hook");
        Runtime.getRuntime().addShutdownHook(shutdownHook);
        try (RemoteClient client = RemoteClient.open(configPath)) {
            return client.authenticate(
                    request, prompt -> displayPrompt(prompt, out, demoMode, afterFlushHook));
        } finally {
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
                // JVM shutdown is already in progress.
            }
        }
    }

    /**
     * Writes the reader DNS name, TLS EKM comparison code, and remaining TTL,
     * flushing and checking stream health strictly BEFORE returning so the
     * SDK sends {@code pyloros_attempt_ack_prompt} only after display succeeds.
     */
    private static void displayPrompt(Prompt prompt, PrintWriter out, boolean demoMode,
                                      Runnable afterFlushHook) throws IOException {
        if (demoMode) {
            out.println("[SIMULATION PROMPT — NO HARDWARE]");
        }
        out.println("=== Pyloros Authentication Prompt ===");
        out.println("  Reader host (TLS SAN) : " + prompt.serverDns());
        out.println("  Comparison code (EKM) : " + prompt.comparisonCode());
        out.println("  Time remaining        : " + prompt.remaining().toMillis() + " ms");
        out.println("Confirm the reader host and comparison code match the reader prompt "
                + "before presenting your token (Ctrl-C to cancel).");
        out.flush();
        if (out.checkError()) {
            throw new IOException("failed to flush authentication prompt to console output");
        }
        if (afterFlushHook != null) {
            afterFlushHook.run();
        }
    }

    private static int reportResult(AuthenticationResult result, boolean demoMode,
                                    PrintWriter out, PrintWriter err) {
        String prefix = demoMode ? "[SIMULATION / DEMO — NO HARDWARE] " : "";
        Outcome outcome = result.outcome();
        if (result.isVerified()) {
            out.println(prefix + "VERIFIED: keyIndex=" + result.keyIndex().orElse(-1)
                    + " profile=" + result.profile().map(Enum::name).orElse("UNKNOWN")
                    + (result.responseBeforeAck() ? " (responseBeforeAck=true)" : ""));
            out.flush();
            return EXIT_VERIFIED;
        }
        err.println(prefix + formatFailureMessage(outcome));
        err.flush();
        return exitCodeFor(outcome);
    }

    private static String formatFailureMessage(Outcome outcome) {
        return switch (outcome) {
            case REJECTED -> "REJECTED: operator rejected the authentication request at the reader.";
            case NOT_VERIFIED -> "NOT_VERIFIED: token signature did not match any enrolled account key.";
            case TIMEOUT -> "TIMEOUT: authentication timed out before a token proof was received.";
            case CANCELLED -> "CANCELLED: authentication attempt was cancelled locally.";
            case EARLY_RESPONSE -> "EARLY_RESPONSE: proof arrived before prompt display acknowledgement.";
            case HOST_DENIED -> "HOST_DENIED: reader proxy denied this client identity.";
            case PROFILE_DENIED -> "PROFILE_DENIED: no allowed token profile was accepted by the reader.";
            case PROMPT_NOT_SHOWN -> "PROMPT_NOT_SHOWN: reader did not issue an interactive prompt.";
            case DISPLAY_FAILED -> "DISPLAY_FAILED: local console failed to display the comparison code.";
            case BUSY -> "BUSY: reader proxy is already serving another authentication attempt.";
            case UNAVAILABLE -> "UNAVAILABLE: contactless reader or token is unavailable.";
            case SIGNING_FAILED -> "SIGNING_FAILED: hardware token failed to produce a signature.";
            case UNREACHABLE -> "UNREACHABLE: could not connect to the remote reader proxy.";
            case TLS_ERROR -> "TLS_ERROR: mTLS 1.3 handshake or peer verification failed.";
            case PROTOCOL_MISMATCH -> "PROTOCOL_MISMATCH: reader proxy does not support protocol v3.";
            case PROTOCOL_ERROR -> "PROTOCOL_ERROR: malformed protocol v3 response from reader proxy.";
            case REMOTE_ERROR -> "REMOTE_ERROR: reader proxy reported an internal error.";
            case INTERNAL_ERROR -> "INTERNAL_ERROR: native client library reported an internal failure.";
            case CONTRACT_ERROR -> "CONTRACT_ERROR: native result violated ABI contract invariants.";
            case VERIFIED -> "VERIFIED";
        };
    }

    static int exitCodeFor(Outcome outcome) {
        return switch (outcome) {
            case VERIFIED -> EXIT_VERIFIED;
            case REJECTED -> EXIT_REJECTED;
            case NOT_VERIFIED -> EXIT_NOT_VERIFIED;
            case TIMEOUT -> EXIT_TIMEOUT;
            case CANCELLED -> EXIT_CANCELLED;
            case EARLY_RESPONSE -> EXIT_EARLY_RESPONSE;
            case HOST_DENIED, PROFILE_DENIED, PROMPT_NOT_SHOWN, DISPLAY_FAILED ->
                    EXIT_POLICY_OR_DISPLAY;
            case BUSY, UNAVAILABLE, SIGNING_FAILED, UNREACHABLE, TLS_ERROR,
                 PROTOCOL_MISMATCH, PROTOCOL_ERROR, REMOTE_ERROR, INTERNAL_ERROR,
                 CONTRACT_ERROR -> EXIT_READER_OR_TRANSPORT;
        };
    }

    private static List<AccountKey> loadKeyFiles(List<KeySpec> specs) throws IOException {
        List<AccountKey> keys = new ArrayList<>(specs.size());
        for (KeySpec spec : specs) {
            byte[] pem = Files.readAllBytes(spec.pemFile());
            keys.add(new AccountKey(spec.profile(), pem));
        }
        return keys;
    }

    static Profile parseProfile(String raw) {
        return switch (raw.trim().toLowerCase(Locale.ROOT).replace('_', '-')) {
            case "piv-p256" -> Profile.PIV_P256;
            case "mastercard-cda" -> Profile.MASTERCARD_CDA;
            case "visa-fdda" -> Profile.VISA_FDDA;
            default -> throw new IllegalArgumentException(
                    "unknown profile '" + raw + "' (expected: piv-p256, mastercard-cda, visa-fdda)");
        };
    }

    private static void printHelp(PrintWriter out) {
        out.println("Usage:");
        out.println("  Real mode:");
        out.println("    PylorosConsoleDemo --library-dir <dir> --library-sha256 <hex> --bridge-sha256 <hex> \\");
        out.println("      --config <remote.conf> --account <pseudonym> --key <profile>:<pem-file> [--key ...] \\");
        out.println("      [--allow-profile <profile>] [--timeout-ms <100..60000>] [--allow-early-response]");
        out.println();
        out.println("  Hardwareless simulation mode (never fallen back to from real mode):");
        out.println("    PylorosConsoleDemo --library-dir <dir> --library-sha256 <hex> --bridge-sha256 <hex> \\");
        out.println("      --demo [--demo-scenario verified|rejected|not-verified|timeout|cancel]");
        out.println();
        out.println("Native library options:");
        out.println("  --library-dir <dir>       Protected directory holding libpyloros and pyloros_jni");
        out.println("  --library <path>          Explicit path to libpyloros (.so / .dylib / .dll)");
        out.println("  --bridge <path>           Explicit path to JNI bridge (.so / .dylib / .dll)");
        out.println("  --library-sha256 <hex>    Expected SHA-256 of libpyloros (or PYLOROS_LIBRARY_SHA256)");
        out.println("  --bridge-sha256 <hex>     Expected SHA-256 of JNI bridge (or PYLOROS_BRIDGE_SHA256)");
        out.println();
        out.println("Exit codes:");
        out.println("   0  VERIFIED");
        out.println("   2  CLI usage error");
        out.println("   3  REJECTED by operator at reader");
        out.println("   4  NOT_VERIFIED (signature mismatch)");
        out.println("   5  TIMEOUT");
        out.println("   6  CANCELLED locally");
        out.println("   7  EARLY_RESPONSE (before prompt display ACK)");
        out.println("   8  Policy refusal or prompt display failure");
        out.println("   9  Reader, transport, TLS, or protocol failure");
        out.println("  10  Native loader or client setup failure");
    }

    private record KeySpec(Profile profile, Path pemFile) {}

    private static final class CliOptions {
        boolean help;
        Path libraryDir;
        Path library;
        Path bridge;
        String librarySha256;
        String bridgeSha256;
        Path config;
        String account;
        final List<KeySpec> keySpecs = new ArrayList<>();
        final Set<Profile> allowedProfiles = EnumSet.noneOf(Profile.class);
        int timeoutMs;
        boolean allowEarlyResponse;
        boolean demo;
        String demoScenario = "verified";

        static CliOptions parse(String[] args, Map<String, String> env) {
            CliOptions o = new CliOptions();
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "--help", "-h" -> {
                        o.help = true;
                        return o;
                    }
                    case "--demo" -> o.demo = true;
                    case "--allow-early-response" -> o.allowEarlyResponse = true;
                    case "--library-dir" -> o.libraryDir = Path.of(nextValue(args, ++i, arg));
                    case "--library" -> o.library = Path.of(nextValue(args, ++i, arg));
                    case "--bridge" -> o.bridge = Path.of(nextValue(args, ++i, arg));
                    case "--library-sha256" -> o.librarySha256 = nextValue(args, ++i, arg);
                    case "--bridge-sha256" -> o.bridgeSha256 = nextValue(args, ++i, arg);
                    case "--config" -> o.config = Path.of(nextValue(args, ++i, arg));
                    case "--account" -> o.account = nextValue(args, ++i, arg);
                    case "--key" -> o.keySpecs.add(parseKeySpec(nextValue(args, ++i, arg)));
                    case "--allow-profile" -> o.allowedProfiles.add(parseProfile(nextValue(args, ++i, arg)));
                    case "--timeout-ms" -> o.timeoutMs = parseTimeoutMs(nextValue(args, ++i, arg));
                    case "--demo-scenario" -> o.demoScenario = nextValue(args, ++i, arg);
                    default -> throw new IllegalArgumentException("unknown option: " + arg);
                }
            }
            o.resolveDefaultsAndValidate(env);
            return o;
        }

        private void resolveDefaultsAndValidate(Map<String, String> env) {
            if (librarySha256 == null) {
                librarySha256 = env.get("PYLOROS_LIBRARY_SHA256");
            }
            if (bridgeSha256 == null) {
                bridgeSha256 = env.get("PYLOROS_BRIDGE_SHA256");
            }
            resolveLibraryPaths();
            if (librarySha256 == null || librarySha256.isBlank()) {
                throw new IllegalArgumentException(
                        "--library-sha256 (or PYLOROS_LIBRARY_SHA256) is required");
            }
            if (bridgeSha256 == null || bridgeSha256.isBlank()) {
                throw new IllegalArgumentException(
                        "--bridge-sha256 (or PYLOROS_BRIDGE_SHA256) is required");
            }
            if (allowedProfiles.isEmpty()) {
                allowedProfiles.addAll(Profile.defaults());
            }
            validateModeConstraints();
        }

        private void resolveLibraryPaths() {
            if (libraryDir != null && (library != null || bridge != null)) {
                throw new IllegalArgumentException(
                        "specify either --library-dir or both --library and --bridge, not both");
            }
            if (libraryDir != null) {
                String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
                boolean win = os.startsWith("windows");
                boolean mac = os.contains("mac");
                library = libraryDir.resolve(
                        win ? "pyloros.dll" : (mac ? "libpyloros.dylib" : "libpyloros.so"));
                bridge = libraryDir.resolve(
                        win ? "pyloros_jni.dll" : (mac ? "libpyloros_jni.dylib" : "libpyloros_jni.so"));
                return;
            }
            if (library == null || bridge == null) {
                throw new IllegalArgumentException(
                        "provide --library-dir <dir> or both --library <path> and --bridge <path>");
            }
        }

        private void validateModeConstraints() {
            if (demo) {
                if (config != null || !keySpecs.isEmpty()) {
                    throw new IllegalArgumentException(
                            "--demo cannot be combined with --config or --key");
                }
                if (allowEarlyResponse) {
                    throw new IllegalArgumentException(
                            "--allow-early-response cannot be used with --demo");
                }
                DemoSimulation.Scenario.parse(demoScenario);
                return;
            }
            if (config == null) {
                throw new IllegalArgumentException("--config <remote.conf> is required in real mode");
            }
            if (account == null || account.isEmpty()) {
                throw new IllegalArgumentException("--account <pseudonym> is required in real mode");
            }
            if (keySpecs.isEmpty()) {
                throw new IllegalArgumentException(
                        "at least one --key <profile>:<pem-file> is required in real mode");
            }
        }

        private static String nextValue(String[] args, int index, String flag) {
            if (index >= args.length) {
                throw new IllegalArgumentException("missing value for " + flag);
            }
            return args[index];
        }

        private static KeySpec parseKeySpec(String raw) {
            int colon = raw.indexOf(':');
            if (colon <= 0 || colon == raw.length() - 1) {
                throw new IllegalArgumentException(
                        "invalid --key '" + raw + "' (expected <profile>:<pem-file>)");
            }
            Profile profile = parseProfile(raw.substring(0, colon));
            Path file = Path.of(raw.substring(colon + 1));
            return new KeySpec(profile, file);
        }

        private static int parseTimeoutMs(String raw) {
            int ms;
            try {
                ms = Integer.parseInt(raw);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("invalid --timeout-ms: " + raw, e);
            }
            if (ms != 0 && (ms < 100 || ms > 60_000)) {
                throw new IllegalArgumentException("--timeout-ms must be 0 or 100..60000");
            }
            return ms;
        }
    }
}
