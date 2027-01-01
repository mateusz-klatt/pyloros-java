package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs {@link FreshJvmProbe} in child JVMs, with the mock's ABI overridden where needed. */
class FreshJvmTest {
    static String run(String mode, String abi, String... extraArgs)
            throws IOException, InterruptedException {
        return runWith(System.getProperty("java.class.path"), mode, abi, extraArgs);
    }

    static String runWith(String classPath, String mode, String abi, String... extraArgs)
            throws IOException, InterruptedException {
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
                "-cp", classPath,
                FreshJvmProbe.class.getName(), mode));
        cmd.addAll(List.of(extraArgs));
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

    @Test
    void refusesToLoadWithoutSha256() throws Exception {
        assertEquals("probe ok", run("no-sha256", null));
    }

    @Test
    void releasesANativeHandleOnce() throws Exception {
        assertEquals("probe ok", run("release-once", null));
    }

    @Test
    @EnabledOnOs(OS.LINUX) // macOS compares the names
    void comparesTheOwnerByUserId() throws Exception {
        assertEquals("probe ok", run("unknown-user-name", null));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS) // WindowsFileTest has the Windows case, which loads
    void refusesToUseALibraryThatTheProcessLoadedBefore(@TempDir Path other) throws Exception {
        Path library = TestNatives.library();
        Path copy = Files.copy(library, other.resolve(library.getFileName()));
        assertEquals("probe ok", run("another-library-first", null, copy.toString()));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void refusesToUseAnotherFileFromTheSameDirectory() throws Exception {
        // The system compares the name inside the library, not the name of the file.
        Path library = TestNatives.library();
        Path old = Files.copy(library, library.resolveSibling("old-" + library.getFileName()),
                StandardCopyOption.REPLACE_EXISTING);
        try {
            assertEquals("probe ok", run("another-library-first", null, old.toString()));
        } finally {
            Files.delete(old);
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS) // there loadCore looks for the library, not JNI_OnLoad
    void refusesABridgeThatHasNoLibraryNextToIt(@TempDir Path alone) throws Exception {
        Path bridge = TestNatives.bridge();
        Path copy = Files.copy(bridge, alone.resolve(bridge.getFileName()));
        assertEquals("probe ok", run("bridge-alone", null, copy.toString()));
    }

    @Test
    void refusesABridgeWithoutTheSdk(@TempDir Path empty) throws Exception {
        assertEquals("probe ok",
                run("bridge-without-its-class", null, empty.toString(), "java.lang.NoClassDefFoundError"));
    }

    @Test
    void refusesABridgeOfAnotherSdkVersion(@TempDir Path other) throws Exception {
        // Its NativeApi has none of the methods that the bridge registers.
        Path source = Files.writeString(other.resolve("NativeApi.java"),
                "package ie.klatt.pyloros; final class NativeApi {}");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "-d", other.toString(), source.toString()));
        assertEquals("probe ok",
                run("bridge-without-its-class", null, other.toString(), "java.lang.NoSuchMethodError"));
    }

    @ParameterizedTest
    @Tag("mock") // PYLOROS_MOCK_ABI is a test-double switch
    @ValueSource(strings = {"0x00020000", "0x00000005"})
    void unsupportedAbiIsRejectedInJniOnLoad(String abi) throws Exception {
        assertEquals("probe ok", run("abi-reject", abi));
    }

    @Test
    @Tag("mock")
    void windowsRefusesSubstMappedNetworkShortAndJunctionPaths() throws Exception {
        if (!TestNatives.windows()) {
            return;
        }
        Path stage = TestNatives.dir();
        Path lib = TestNatives.library();
        Path bridge = TestNatives.bridge();
        String libSha = TestNatives.sha256(lib);
        String bridgeSha = TestNatives.sha256(bridge);

        // 1. Positive control on direct local disk.
        assertEquals("probe ok", run("expect-allow", null,
                lib.toString(), libSha, bridge.toString(), bridgeSha));

        // 2. subst alias (refused even when pointing at a trusted directory).
        char substDrive = findFreeWindowsDriveLetter();
        execWinTool(true, system32("subst.exe"), substDrive + ":", stage.toString());
        try {
            assertEquals("probe ok", run("expect-refuse", null,
                    substDrive + ":\\pyloros.dll", libSha,
                    substDrive + ":\\pyloros_jni.dll", bridgeSha));
        } finally {
            execWinTool(false, system32("subst.exe"), substDrive + ":", "/D");
        }

        // 3. Mapped network drive via administrative share (net use Z: \\localhost\<Drive>$).
        char netDrive = findFreeWindowsDriveLetter();
        char rootLetter = stage.getRoot().toString().charAt(0);
        String share = "\\\\localhost\\" + rootLetter + "$";
        Path rel = stage.getRoot().relativize(stage);
        WinToolResult netMount = execWinTool(false, system32("net.exe"),
                "use", netDrive + ":", share, "/persistent:no");
        if (netMount.exitCode() == 0) {
            try {
                Path netDir = Path.of(netDrive + ":\\").resolve(rel);
                assertEquals("probe ok", run("expect-refuse", null,
                        netDir.resolve("pyloros.dll").toString(), libSha,
                        netDir.resolve("pyloros_jni.dll").toString(), bridgeSha));
            } finally {
                execWinTool(false, system32("net.exe"), "use", netDrive + ":", "/delete", "/y");
            }
        }

        // 4. Junctions (trusted target allowed after toRealPath; untrusted target refused;
        //    unresolved junction passed directly to native loadCore refused with ERR_PATH).
        Path scratch = Files.createDirectory(
                stage.getParent().resolve(".pyloros-win-alias-" + UUID.randomUUID()));
        TestNatives.restrictWindowsDirectory(scratch);
        try {
            Path untrustedTarget = Files.createDirectory(scratch.resolve("untrusted-target"));
            Files.copy(lib, untrustedTarget.resolve("pyloros.dll"), StandardCopyOption.REPLACE_EXISTING);
            Files.copy(bridge, untrustedTarget.resolve("pyloros_jni.dll"), StandardCopyOption.REPLACE_EXISTING);
            // Grant Everyone (S-1-1-0) Modify on untrustedTarget so raw DACL check refuses it.
            execWinTool(true, system32("icacls.exe"), untrustedTarget.toString(),
                    "/grant", "*S-1-1-0:(OI)(CI)M");

            Path juncUntrusted = scratch.resolve("junc-untrusted");
            execWinTool(true, system32("cmd.exe"), "/c", "mklink", "/J",
                    juncUntrusted.toString(), untrustedTarget.toString());
            assertEquals("probe ok", run("expect-refuse", null,
                    juncUntrusted.resolve("pyloros.dll").toString(), libSha,
                    juncUntrusted.resolve("pyloros_jni.dll").toString(), bridgeSha));

            Path juncTrusted = scratch.resolve("junc-trusted");
            execWinTool(true, system32("cmd.exe"), "/c", "mklink", "/J",
                    juncTrusted.toString(), stage.toString());
            // NativeLibraries.load resolves toRealPath() -> trusted stage -> passes.
            assertEquals("probe ok", run("expect-allow", null,
                    juncTrusted.resolve("pyloros.dll").toString(), libSha,
                    juncTrusted.resolve("pyloros_jni.dll").toString(), bridgeSha));
            // Passing the unresolved junction path directly to native loadCore -> refused (-4).
            assertEquals("probe ok", run("win-native-raw-refuse", null,
                    bridge.toString(),
                    juncTrusted.resolve("pyloros_jni.dll").toString(),
                    juncTrusted.resolve("pyloros.dll").toString(),
                    libSha));

            // 5. 8.3 short path passed directly to native loadCore -> refused (-4).
            Path longDir = Files.createDirectory(
                    scratch.resolve("pyloros-eight-dot-three-long-directory"));
            TestNatives.restrictWindowsDirectory(longDir);
            Files.copy(lib, longDir.resolve("pyloros.dll"), StandardCopyOption.REPLACE_EXISTING);
            Files.copy(bridge, longDir.resolve("pyloros_jni.dll"), StandardCopyOption.REPLACE_EXISTING);
            WinToolResult shortQuery = execWinTool(false, system32("cmd.exe"),
                    "/c", "for", "%I", "in", "(\"" + longDir + "\")", "do", "@echo", "%~sI");
            String shortDir = shortQuery.output().trim();
            if (shortQuery.exitCode() == 0 && !shortDir.isEmpty()
                    && !shortDir.equalsIgnoreCase(longDir.toString())) {
                assertEquals("probe ok", run("win-native-raw-refuse", null,
                        longDir.resolve("pyloros_jni.dll").toString(),
                        shortDir + "\\pyloros_jni.dll",
                        shortDir + "\\pyloros.dll",
                        libSha));
            }
        } finally {
            deleteWindowsScratch(scratch);
        }
    }

    record WinToolResult(int exitCode, String output) {}

    static String system32(String exe) {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isEmpty()) {
            root = "C:\\Windows";
        }
        return Path.of(root, "System32", exe).toString();
    }

    private static char findFreeWindowsDriveLetter() {
        for (char c = 'Z'; c >= 'G'; c--) {
            if (!Files.exists(Path.of(c + ":\\"))) {
                return c;
            }
        }
        throw new IllegalStateException("no free Windows drive letter for alias test");
    }

    static WinToolResult execWinTool(boolean requireZero, String... cmd)
            throws IOException, InterruptedException {
        return execWinTool(requireZero, new ProcessBuilder(cmd));
    }

    static WinToolResult execWinTool(boolean requireZero, ProcessBuilder command)
            throws IOException, InterruptedException {
        String tool = command.command().get(0);
        Process p = command.redirectErrorStream(true).start();
        byte[] bytes = p.getInputStream().readAllBytes();
        assertTrue(p.waitFor(30, TimeUnit.SECONDS), "command timed out: " + tool);
        String out = new String(bytes, StandardCharsets.UTF_8).trim();
        if (requireZero) {
            assertEquals(0, p.exitValue(), tool + " failed: " + out);
        }
        return new WinToolResult(p.exitValue(), out);
    }

    /** Values go into the environment, so neither the script nor a command line shows them. */
    static String runPowerShell(String script, Map<String, String> environment)
            throws IOException, InterruptedException {
        ProcessBuilder command = new ProcessBuilder(
                system32("WindowsPowerShell\\v1.0\\powershell.exe"), "-NoProfile", "-NonInteractive",
                "-EncodedCommand", Base64.getEncoder().encodeToString(script.getBytes(StandardCharsets.UTF_16LE)));
        command.environment().putAll(environment);
        return execWinTool(true, command).output();
    }

    static void deleteWindowsScratch(Path scratch) {
        // Remove junctions before walking contents so targets are never traversed through links.
        for (String linkName : List.of("junc-untrusted", "junc-trusted")) {
            Path link = scratch.resolve(linkName);
            try {
                Files.deleteIfExists(link);
            } catch (IOException ignored) {
                // Best-effort cleanup.
            }
        }
        try (var walk = Files.walk(scratch)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // Best-effort cleanup if a failed child JVM briefly lingers.
                }
            }
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }
}
