package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs {@link FreshJvmProbe} in child JVMs, with the mock's ABI overridden where needed. */
class FreshJvmTest {
    private static String run(String mode, String abi) throws IOException, InterruptedException {
        Path java = Path.of(System.getProperty("java.home"), "bin",
                TestNatives.windows() ? "java.exe" : "java");
        List<String> cmd = new ArrayList<>();
        // In a sanitizer run the child needs the ASan runtime as well. env sets it
        // after exec, so a SIP-protected launcher cannot strip it on macOS.
        String asan = System.getenv("PYLOROS_ASAN_RT");
        if (asan != null && !asan.isEmpty()) {
            boolean mac = System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("mac");
            cmd.add("/usr/bin/env");
            cmd.add((mac ? "DYLD_INSERT_LIBRARIES=" : "LD_PRELOAD=") + asan);
        }
        cmd.add(java.toString());
        // Pass on the JaCoCo agent, so code run in the child counts towards coverage.
        ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                .filter(arg -> arg.startsWith("-javaagent:") && arg.contains("jacoco"))
                .forEach(cmd::add);
        cmd.addAll(List.of(
                "-Dpyloros.test.nativeDir=" + TestNatives.dir(),
                "-cp", System.getProperty("java.class.path"),
                FreshJvmProbe.class.getName(), mode));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        if (abi != null) {
            pb.environment().put("PYLOROS_MOCK_ABI", abi);
        } else {
            pb.environment().remove("PYLOROS_MOCK_ABI");
        }
        // Send the child's output to a file: reading it only after waitFor could
        // block on a full pipe when the child writes a lot (sanitizer logs).
        Path log = Files.createTempFile("pyloros-probe", ".log");
        try {
            pb.redirectOutput(log.toFile());
            Process p = pb.start();
            if (!p.waitFor(60, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                throw new AssertionError("probe timed out");
            }
            String out = Files.readString(log, StandardCharsets.UTF_8);
            assertEquals(0, p.exitValue(), out);
            // The verdict is the probe's own line; sanitizer logs may surround it.
            return out.lines().filter(l -> l.startsWith("probe ")).reduce((a, b) -> b).orElse(out);
        } finally {
            Files.deleteIfExists(log);
        }
    }

    @Test
    @Tag("mock") // opens a config path that only the test double accepts
    void openBeforeLoadAndWrongDigestFail() throws Exception {
        assertEquals("probe ok", run("fresh-load", null));
    }

    @Test
    void loaderRefusesUnsafePathsAndBadDigests() throws Exception {
        assertEquals("probe ok", run("loader-checks", null));
    }

    @ParameterizedTest
    @Tag("mock") // PYLOROS_MOCK_ABI is a test-double switch
    @ValueSource(strings = {"0x00020000", "0x00000005"})
    void unsupportedAbiIsRejectedInJniOnLoad(String abi) throws Exception {
        assertEquals("probe ok", run("abi-reject", abi));
    }
}
