package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ie.klatt.pyloros.example.PylorosConsoleDemo;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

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
    void demoScenariosProduceDistinctExitCodesAndMessages() {
        RunOutput rejected = runDemo("rejected");
        assertEquals(PylorosConsoleDemo.EXIT_REJECTED, rejected.code());
        assertTrue(rejected.err().contains("[SIMULATION / DEMO — NO HARDWARE] REJECTED:"));

        RunOutput notVerified = runDemo("not-verified");
        assertEquals(PylorosConsoleDemo.EXIT_NOT_VERIFIED, notVerified.code());
        assertTrue(notVerified.err().contains("[SIMULATION / DEMO — NO HARDWARE] NOT_VERIFIED:"));

        RunOutput timeout = runDemo("timeout", "--timeout-ms", "300");
        assertEquals(PylorosConsoleDemo.EXIT_TIMEOUT, timeout.code());
        assertTrue(timeout.err().contains("[SIMULATION / DEMO — NO HARDWARE] TIMEOUT:"));

        RunOutput cancel = runDemo("cancel");
        assertEquals(PylorosConsoleDemo.EXIT_CANCELLED, cancel.code());
        assertTrue(cancel.err().contains("[SIMULATION / DEMO — NO HARDWARE] CANCELLED:"));
    }
}
