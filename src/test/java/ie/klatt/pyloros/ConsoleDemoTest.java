package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ie.klatt.pyloros.example.PylorosConsoleDemo;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Contract tests for {@link PylorosConsoleDemo} against the {@code libpyloros}
 * test double: verifies CLI argument validation, prompt flush-before-ACK
 * ordering, shared exit code table (0/1/2/3/4/10), {@code SIGINT} temporary
 * credential cleanup, and zero fallback from real mode to {@code --demo}.
 */
@Tag("mock")
class ConsoleDemoTest {
    private static Path lib;
    private static Path bridge;
    private static String libSha;
    private static String bridgeSha;
    private static Path mockConfig;

    @BeforeAll
    static void init() throws Exception {
        lib = TestNatives.library();
        bridge = TestNatives.bridge();
        libSha = TestNatives.sha256(lib);
        bridgeSha = TestNatives.sha256(bridge);
        mockConfig = TestNatives.dir().resolve("remote.conf");
    }

    private record RunOutput(int code, String out, String err) {}

    private static RunOutput exec(String... args) {
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int rc = PylorosConsoleDemo.run(
                args, new PrintWriter(outBuf), new PrintWriter(errBuf));
        return new RunOutput(rc, outBuf.toString(), errBuf.toString());
    }

    private static Path writeSyntheticPem(Path dir, String name, String label) throws IOException {
        Path p = dir.resolve(name);
        Files.writeString(p,
                "-----BEGIN PUBLIC KEY-----\n" + label + "\n-----END PUBLIC KEY-----\n",
                StandardCharsets.US_ASCII);
        return p;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    @Test
    void helpPrintsUsageAndExitsZero() {
        RunOutput r = exec("--help");
        assertEquals(PylorosConsoleDemo.EXIT_HELP, r.code());
        assertTrue(r.out().contains("PylorosConsoleDemo"));
        assertTrue(r.out().contains("Exit codes:"));
        assertEquals("", r.err());
    }

    @Test
    void usageErrorsRejectInvalidOrAmbiguousOptions(@TempDir Path dir) throws Exception {
        Path pem = writeSyntheticPem(dir, "k.pem", "synthetic-usage");

        // Missing digests -> EXIT_ERROR (1)
        assertEquals(PylorosConsoleDemo.EXIT_ERROR,
                exec("--library-dir", TestNatives.dir().toString(), "--demo").code());

        // Combining --demo with real-mode --config or --key is strictly refused -> EXIT_ERROR (1)
        RunOutput mixed = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo",
                "--config", mockConfig.toString());
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, mixed.code());
        assertTrue(mixed.err().contains("--demo cannot be combined"));

        RunOutput mixedKey = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, mixedKey.code());

        // --allow-early-response is not offered by the CLI
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo",
                "--allow-early-response").code());

        // Both --library-dir and --library refused
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library", lib.toString(),
                "--bridge", bridge.toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo").code());

        // Missing real-mode required flags
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString()).code());

        // Invalid profile or timeout
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:verify:0",
                "--key", "bad-profile:" + pem).code());

        assertEquals(PylorosConsoleDemo.EXIT_ERROR, exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:verify:0",
                "--key", "piv-p256:" + pem,
                "--timeout-ms", "50").code());
    }

    @Test
    void verifiedScenarioFlushesPromptAndReportsMatchedKey(@TempDir Path dir) throws Exception {
        Path pem0 = writeSyntheticPem(dir, "k0.pem", "demo-k0");
        Path pem1 = writeSyntheticPem(dir, "k1.pem", "demo-k1");

        RunOutput r = exec(
                "--library", lib.toString(),
                "--bridge", bridge.toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:verify:1",
                "--key", "piv-p256:" + pem0,
                "--key", "piv-p256:" + pem1,
                "--timeout-ms", "5000");

        assertEquals(PylorosConsoleDemo.EXIT_VERIFIED, r.code(), r.err());
        assertTrue(r.out().contains("reader.example.test"), r.out());
        assertTrue(r.out().contains("7K3M-Q9TZ"), r.out());
        assertTrue(r.out().contains("VERIFIED: keyIndex=1 profile=PIV_P256"), r.out());
        assertFalse(r.out().contains("SIMULATION"), "real mode must never print simulation label");
    }

    @Test
    void sharedExitCodeMapAndNoFallbackToSimulationOnRealError(@TempDir Path dir) throws Exception {
        Path pem = writeSyntheticPem(dir, "k0.pem", "demo-outcomes");

        // Operator rejected -> EXIT_DENIED (2)
        RunOutput rejected = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:reject",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, rejected.code());
        assertTrue(rejected.err().contains("REJECTED:"));
        assertFalse(rejected.out().contains("SIMULATION"));
        assertFalse(rejected.err().contains("SIMULATION"));

        // Signature mismatch -> EXIT_DENIED (2)
        RunOutput wrongKey = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:wrong-key",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, wrongKey.code());
        assertTrue(wrongKey.err().contains("NOT_VERIFIED:"));

        // Early response -> EXIT_DENIED (2)
        RunOutput earlyDenied = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:early:0",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, earlyDenied.code());
        assertTrue(earlyDenied.err().contains("EARLY_RESPONSE:"));

        // Policy refusal (host-denied) -> EXIT_DENIED (2)
        RunOutput hostDenied = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:host-denied",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, hostDenied.code());
        assertTrue(hostDenied.err().contains("HOST_DENIED:"));

        // Timeout / prompt-not-shown -> EXIT_TIMEOUT (4)
        assertEquals(4, PylorosConsoleDemo.exitCodeFor(Outcome.TIMEOUT));
        assertEquals(4, PylorosConsoleDemo.exitCodeFor(Outcome.PROMPT_NOT_SHOWN));
        assertEquals(3, PylorosConsoleDemo.exitCodeFor(Outcome.CANCELLED));
        assertEquals(2, PylorosConsoleDemo.exitCodeFor(Outcome.PROFILE_DENIED));
        assertEquals(1, PylorosConsoleDemo.exitCodeFor(Outcome.UNREACHABLE));

        // Protocol error -> EXIT_ERROR (1)
        RunOutput protoErr = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:bad-code",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, protoErr.code());
        assertTrue(protoErr.err().contains("PROTOCOL_ERROR:"));

        // Bad config -> EXIT_ERROR (1), never falls back to --demo
        RunOutput badConf = exec(
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.resolveSibling("bad-ca.conf").toString(),
                "--account", "mock:verify:0",
                "--key", "piv-p256:" + pem);
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, badConf.code());
        assertTrue(badConf.err().contains("CONFIG"));
        assertFalse(badConf.out().contains("SIMULATION"));
        assertFalse(badConf.err().contains("SIMULATION"));
    }

    @Test
    void emvOptInPrintsPasswordNoticeAndVerifies(@TempDir Path dir) throws Exception {
        Path emvPem = writeSyntheticPem(dir, "cda.pem", "demo-cda");
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int rc = PylorosConsoleDemo.run(
                new String[] {
                    "--library-dir", TestNatives.dir().toString(),
                    "--config", mockConfig.toString(),
                    "--account", "mock:verify:0",
                    "--key", "mastercard-cda:" + emvPem,
                    "--allow-profile", "mastercard-cda"
                },
                Map.of("PYLOROS_LIBRARY_SHA256", libSha, "PYLOROS_BRIDGE_SHA256", bridgeSha),
                new PrintWriter(outBuf),
                new PrintWriter(errBuf));
        assertEquals(PylorosConsoleDemo.EXIT_VERIFIED, rc, errBuf.toString());
        assertTrue(errBuf.toString().contains("EMV profiles are enabled"));
        assertTrue(outBuf.toString().contains("profile=MASTERCARD_CDA"));
    }

    @Test
    void brokenConsoleOutputFailsPromptDisplayBeforeAck(@TempDir Path dir) throws Exception {
        Path pem = writeSyntheticPem(dir, "k.pem", "demo-broken-out");
        Writer brokenOut = new Writer() {
            @Override
            public void write(char[] cbuf, int off, int len) throws IOException {
                throw new IOException("broken console pipe");
            }

            @Override
            public void flush() throws IOException {
                throw new IOException("broken console pipe");
            }

            @Override
            public void close() {}
        };
        StringWriter errBuf = new StringWriter();
        // mock:instant:0 would immediately return VERIFIED if ACK were ever sent!
        int rc = PylorosConsoleDemo.run(
                new String[] {
                    "--library-dir", TestNatives.dir().toString(),
                    "--library-sha256", libSha,
                    "--bridge-sha256", bridgeSha,
                    "--config", mockConfig.toString(),
                    "--account", "mock:instant:0",
                    "--key", "piv-p256:" + pem
                },
                new PrintWriter(brokenOut),
                new PrintWriter(errBuf));
        assertEquals(PylorosConsoleDemo.EXIT_ERROR, rc);
        assertTrue(errBuf.toString().contains("DISPLAY_FAILED:"));
    }

    @Test
    void threadInterruptCancelsHangingAttemptWithExitCode3(@TempDir Path dir) throws Exception {
        Path pem = writeSyntheticPem(dir, "k.pem", "demo-cancel");
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        AtomicInteger code = new AtomicInteger(-1);
        Thread t = new Thread(() -> code.set(PylorosConsoleDemo.run(
                new String[] {
                    "--library-dir", TestNatives.dir().toString(),
                    "--library-sha256", libSha,
                    "--bridge-sha256", bridgeSha,
                    "--config", mockConfig.toString(),
                    "--account", "mock:hang",
                    "--key", "piv-p256:" + pem
                },
                new PrintWriter(outBuf),
                new PrintWriter(errBuf))));
        t.start();
        Thread.sleep(100);
        t.interrupt();
        t.join(5_000);
        assertFalse(t.isAlive());
        assertEquals(PylorosConsoleDemo.EXIT_CANCELLED, code.get(), errBuf.toString());
        assertEquals(3, code.get());
        assertTrue(errBuf.toString().contains("CANCELLED:"));
    }

    @Test
    void freshJvmRejectsBadSha256WithCode10AndAcceptsValidSha256(@TempDir Path dir) throws Exception {
        Path pem = writeSyntheticPem(dir, "fresh.pem", "fresh-jvm-demo");
        Path javaBin = Path.of(System.getProperty("java.home"), "bin",
                isWindows() ? "java.exe" : "java");
        String cp = System.getProperty("java.class.path");

        // 1. Wrong library SHA-256 in a fresh JVM -> refused with EXIT_LIBRARY_LOAD (10)
        ProcessBuilder badLibPb = new ProcessBuilder(buildChildCmd(javaBin, cp, null,
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", "00".repeat(32),
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:verify:0",
                "--key", "piv-p256:" + pem));
        badLibPb.redirectErrorStream(true);
        Process badProc = badLibPb.start();
        String badOut = new String(badProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(badProc.waitFor(30, TimeUnit.SECONDS));
        assertEquals(PylorosConsoleDemo.EXIT_LIBRARY_LOAD, badProc.exitValue(), badOut);
        assertEquals(10, badProc.exitValue());
        assertTrue(badOut.contains("Native library verification failed"), badOut);

        // 2. Valid digests in a fresh JVM -> EXIT_VERIFIED (0)
        ProcessBuilder okPb = new ProcessBuilder(buildChildCmd(javaBin, cp, null,
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--config", mockConfig.toString(),
                "--account", "mock:verify:0",
                "--key", "piv-p256:" + pem));
        okPb.redirectErrorStream(true);
        Process okProc = okPb.start();
        String okOut = new String(okProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(okProc.waitFor(30, TimeUnit.SECONDS));
        assertEquals(PylorosConsoleDemo.EXIT_VERIFIED, okProc.exitValue(), okOut);
        assertTrue(okOut.contains("VERIFIED: keyIndex=0 profile=PIV_P256"), okOut);
    }

    @Test
    void sigintAfterPromptCancelsAndDeletesTemporaryDemoCredentials(@TempDir Path dir)
            throws Exception {
        if (isWindows()) {
            return;
        }
        Path isolatedTmp = Files.createDirectory(dir.resolve("isolated-tmp"));
        Files.setPosixFilePermissions(isolatedTmp, PosixFilePermissions.fromString("rwx------"));

        Path javaBin = Path.of(System.getProperty("java.home"), "bin", "java");
        String cp = System.getProperty("java.class.path");
        ProcessBuilder pb = new ProcessBuilder(buildChildCmd(javaBin, cp, isolatedTmp,
                "--library-dir", TestNatives.dir().toString(),
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo",
                "--demo-scenario", "timeout",
                "--account", "mock:hang"));
        pb.redirectErrorStream(true);
        Process child = pb.start();

        StringBuilder fullOutput = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
            boolean sawPrompt = false;
            String line;
            while ((line = reader.readLine()) != null) {
                fullOutput.append(line).append('\n');
                if (!sawPrompt && line.contains("Comparison code (EKM) :")) {
                    sawPrompt = true;
                    Process killer = new ProcessBuilder(
                            "/bin/kill", "-INT", Long.toString(child.pid())).start();
                    assertTrue(killer.waitFor(5, TimeUnit.SECONDS));
                    assertEquals(0, killer.exitValue());
                }
            }
            assertTrue(sawPrompt, "prompt was never displayed before EOF:\n" + fullOutput);
        }
        assertTrue(child.waitFor(10, TimeUnit.SECONDS), "child JVM hung on SIGINT");
        assertTrue(fullOutput.toString().contains("CANCELLED:"), fullOutput.toString());

        List<Path> remaining;
        try (var entries = Files.list(isolatedTmp)) {
            remaining = entries
                    .filter(p -> p.getFileName().toString().startsWith("pyloros-demo-sim-"))
                    .toList();
        }
        assertEquals(List.of(), remaining, "ephemeral demo directory leaked after SIGINT");
    }

    private static List<String> buildChildCmd(Path javaBin, String cp, Path customTmpDir,
                                              String... demoArgs) {
        List<String> cmd = new ArrayList<>();
        String asan = System.getenv("PYLOROS_ASAN_RT");
        if (asan != null && !asan.isEmpty()) {
            boolean mac = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
            cmd.add("/usr/bin/env");
            cmd.add((mac ? "DYLD_INSERT_LIBRARIES=" : "LD_PRELOAD=") + asan);
        }
        cmd.add(javaBin.toString());
        if (customTmpDir != null) {
            cmd.add("-Djava.io.tmpdir=" + customTmpDir);
        }
        cmd.add("-cp");
        cmd.add(cp);
        cmd.add(PylorosConsoleDemo.class.getName());
        cmd.addAll(List.of(demoArgs));
        return cmd;
    }
}
