package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ie.klatt.pyloros.example.PylorosConsoleDemo;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end tests of {@link PylorosConsoleDemo} {@code --demo} mode against
 * the real {@code libpyloros} over loopback mTLS 1.3 protocol v3.
 */
@Tag("real-lib")
class ConsoleDemoRealLibTest {
    private static final Pattern CODE_LINE =
            Pattern.compile("Comparison code \\(EKM\\) : [0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}");

    private static String libDir;
    private static String libSha;
    private static String bridgeSha;

    @BeforeAll
    static void init() throws Exception {
        libDir = TestNatives.dir().toString();
        libSha = TestNatives.sha256(TestNatives.library());
        bridgeSha = TestNatives.sha256(TestNatives.bridge());
    }

    private record RunOutput(int code, String out, String err) {}

    private static RunOutput runDemo(String scenario, String... extra) {
        String[] base = {
            "--library-dir", libDir,
            "--library-sha256", libSha,
            "--bridge-sha256", bridgeSha,
            "--demo",
            "--demo-scenario", scenario
        };
        String[] all = new String[base.length + extra.length];
        System.arraycopy(base, 0, all, 0, base.length);
        System.arraycopy(extra, 0, all, base.length, extra.length);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = PylorosConsoleDemo.run(all, new PrintWriter(out), new PrintWriter(err));
        return new RunOutput(rc, out.toString(), err.toString());
    }

    @Test
    void demoVerifiedLabelsOutputAndDisplaysComparisonCode() {
        RunOutput r = runDemo("verified");
        assertEquals(PylorosConsoleDemo.EXIT_VERIFIED, r.code(), r.err());
        assertTrue(r.out().contains("[SIMULATION / DEMO — NO HARDWARE]"), r.out());
        assertTrue(r.out().contains("reader.demo.pyloros.internal"), r.out());
        assertTrue(CODE_LINE.matcher(r.out()).find(), r.out());
        assertTrue(r.out().contains("VERIFIED: keyIndex=1 profile=PIV_P256"), r.out());
    }

    @Test
    void demoScenariosMatchSharedExitCodeMap() {
        RunOutput rejected = runDemo("rejected");
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, rejected.code());
        assertEquals(2, rejected.code());
        assertTrue(rejected.err().contains("[SIMULATION / DEMO — NO HARDWARE] REJECTED:"));

        RunOutput notVerified = runDemo("not-verified");
        assertEquals(PylorosConsoleDemo.EXIT_DENIED, notVerified.code());
        assertEquals(2, notVerified.code());
        assertTrue(notVerified.err().contains("[SIMULATION / DEMO — NO HARDWARE] NOT_VERIFIED:"));

        RunOutput timeout = runDemo("timeout", "--timeout-ms", "300");
        assertEquals(PylorosConsoleDemo.EXIT_TIMEOUT, timeout.code());
        assertEquals(4, timeout.code());
        assertTrue(timeout.err().contains("[SIMULATION / DEMO — NO HARDWARE] TIMEOUT:"));

        RunOutput cancel = runDemo("cancel");
        assertEquals(PylorosConsoleDemo.EXIT_CANCELLED, cancel.code());
        assertEquals(3, cancel.code());
        assertTrue(cancel.err().contains("[SIMULATION / DEMO — NO HARDWARE] CANCELLED:"));
    }

    @Test
    void sigintDuringRealTlsDemoCancelsAttemptAndDeletesTempDir(@TempDir Path dir)
            throws Exception {
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")) {
            return;
        }
        Path isolatedTmp = Files.createDirectory(dir.resolve("isolated-real-tmp"));
        Files.setPosixFilePermissions(isolatedTmp, PosixFilePermissions.fromString("rwx------"));

        Path javaBin = Path.of(System.getProperty("java.home"), "bin", "java");
        List<String> cmd = new ArrayList<>(List.of(
                javaBin.toString(),
                "-Djava.io.tmpdir=" + isolatedTmp,
                "-cp", System.getProperty("java.class.path"),
                PylorosConsoleDemo.class.getName(),
                "--library-dir", libDir,
                "--library-sha256", libSha,
                "--bridge-sha256", bridgeSha,
                "--demo",
                "--demo-scenario", "timeout",
                "--timeout-ms", "30000"));
        Process child = new ProcessBuilder(cmd).redirectErrorStream(true).start();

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
            assertTrue(sawPrompt, "prompt was never displayed:\n" + fullOutput);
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
}
