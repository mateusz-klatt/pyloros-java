package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Unit tests for Windows loader path rules, pre-load SHA-256 verification,
 * held handle invariants, retry semantics, and permanent post-load refusal.
 * Runs on every host (Linux, macOS, Windows); real Win32 ACL / NTFS /
 * LoadLibraryExW checks run additionally on Windows runners.
 */
class WindowsLoaderTest {
    private static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    @Test
    void uncDeviceAndDriveAbsolutePathRules() {
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("\\\\server\\share\\pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("//server/share/pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("\\\\?\\C:\\pyloros\\pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("\\\\.\\C:\\pyloros\\pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("\\??\\C:\\pyloros\\pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsUncOrDevicePath("/??/C:/pyloros/pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsUncOrDevicePath("C:\\Program Files\\Pyloros\\pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsUncOrDevicePath("\\?"));
        assertFalse(NativeLibraries.isWindowsUncOrDevicePath("\\?a\\x"));
        assertFalse(NativeLibraries.isWindowsUncOrDevicePath("\\??x"));
        assertFalse(NativeLibraries.isWindowsUncOrDevicePath("a"));

        assertTrue(NativeLibraries.isWindowsDriveAbsolutePath("C:\\pyloros\\pyloros.dll"));
        assertTrue(NativeLibraries.isWindowsDriveAbsolutePath("z:/pyloros/pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("C:"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("C:pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("1:\\pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("[\\pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("{:\\pyloros.dll"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("/etc/pyloros.so"));
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("pyloros.dll"));

        assertEquals("C:\\", NativeLibraries.windowsParent("C:\\pyloros.dll"));
        assertEquals("C:\\Program Files\\Pyloros",
                NativeLibraries.windowsParent("C:/Program Files/Pyloros/pyloros.dll"));
        assertNull(NativeLibraries.windowsParent("C:\\"));
        assertNull(NativeLibraries.windowsParent("a"));
    }

    @Test
    void extendedOpenOptionResolutionAndFailClosed() throws Exception {
        assertNotNull(NativeLibraries.resolveExtendedOpenOption(
                "com.sun.nio.file.ExtendedOpenOption", "NOSHARE_WRITE"));
        assertNotNull(NativeLibraries.resolveExtendedOpenOption(
                "com.sun.nio.file.ExtendedOpenOption", "NOSHARE_DELETE"));
        assertThrows(SecurityException.class, () -> NativeLibraries.resolveExtendedOpenOption(
                "com.sun.nio.file.NoSuchOptionClass", "NOSHARE_WRITE"));
        assertThrows(SecurityException.class, () -> NativeLibraries.resolveExtendedOpenOption(
                "com.sun.nio.file.ExtendedOpenOption", "NO_SUCH_CONSTANT"));
        assertThrows(SecurityException.class, () -> NativeLibraries.resolveExtendedOpenOption(
                "java.lang.String", "NOSHARE_WRITE"));
        assertThrows(SecurityException.class, () -> NativeLibraries.resolveExtendedOpenOption(
                "java.time.DayOfWeek", "MONDAY"));
    }

    @Test
    void openNoShareChannelBehavesCorrectlyForHost(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("probe.bin");
        Files.writeString(file, "probe", StandardCharsets.UTF_8);
        assertEquals(file.toRealPath(), NativeLibraries.DEFAULT_OPS.toRealPath(file));
        assertTrue(NativeLibraries.DEFAULT_OPS.isRegularFile(file));
        assertFalse(NativeLibraries.DEFAULT_OPS.isRegularFile(dir));
        if (TestNatives.windows()) {
            try (FileChannel ch = NativeLibraries.DEFAULT_OPS.openNoShare(file)) {
                assertTrue(ch.isOpen());
            }
        } else {
            assertThrows(UnsupportedOperationException.class,
                    () -> NativeLibraries.DEFAULT_OPS.openNoShare(file));
        }
    }

    @Test
    void inputAndResolvedPathRefusals(@TempDir Path dir) throws Exception {
        Path realCore = dir.resolve("pyloros.dll");
        Path realBridge = dir.resolve("pyloros_jni.dll");
        byte[] coreBytes = "core-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] bridgeBytes = "bridge-bytes".getBytes(StandardCharsets.UTF_8);
        Files.write(realCore, coreBytes);
        Files.write(realBridge, bridgeBytes);
        String coreSha = sha256(coreBytes);
        String bridgeSha = sha256(bridgeBytes);

        AtomicReference<Path> resolvedCore = new AtomicReference<>(Path.of("C:\\Trusted\\pyloros.dll"));
        AtomicReference<Path> resolvedBridge = new AtomicReference<>(Path.of("C:\\Trusted\\pyloros_jni.dll"));
        AtomicBoolean failResolve = new AtomicBoolean(false);
        AtomicBoolean coreIsRegular = new AtomicBoolean(true);

        NativeLibraries.Ops ops = new NativeLibraries.Ops() {
            @Override
            public boolean isWindows() {
                return true;
            }

            @Override
            public Path toRealPath(Path path) throws IOException {
                if (failResolve.get()) {
                    throw new IOException("cannot resolve");
                }
                return path.toString().endsWith("pyloros_jni.dll") ? resolvedBridge.get() : resolvedCore.get();
            }

            @Override
            public boolean isRegularFile(Path path) {
                return path.toString().endsWith("pyloros_jni.dll") || coreIsRegular.get();
            }

            @Override
            public FileChannel openNoShare(Path path) throws IOException {
                Path backing = path.toString().endsWith("pyloros_jni.dll") ? realBridge : realCore;
                return FileChannel.open(backing, StandardOpenOption.READ);
            }

            @Override
            public void loadLibrary(String path) {
                // Handled by tests below.
            }

            @Override
            public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
                return NativeLibraries.WIN_OK;
            }
        };

        NativeLibraries.Loader loader = new NativeLibraries.Loader(ops);

        // Input validation: UNC, prefixes, relative, dot segments, mismatched parent.
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("\\\\server\\share\\pyloros.dll"), coreSha,
                Path.of("\\\\server\\share\\pyloros_jni.dll"), bridgeSha));
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("\\\\?\\C:\\Trusted\\pyloros.dll"), coreSha,
                Path.of("\\\\?\\C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("\\??\\C:\\Trusted\\pyloros.dll"), coreSha,
                Path.of("\\??\\C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:pyloros.dll"), coreSha,
                Path.of("C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\Trusted\\..\\Trusted\\pyloros.dll"), coreSha,
                Path.of("C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\Trusted\\.\\pyloros.dll"), coreSha,
                Path.of("C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\DirA\\pyloros.dll"), coreSha,
                Path.of("C:\\DirB\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\"), coreSha,
                Path.of("C:\\pyloros_jni.dll"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\pyloros.dll"), coreSha,
                Path.of("C:\\"), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\a\\b\\pyloros.dll"), coreSha,
                Path.of("C:\\a\\b\\.."), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                Path.of("C:\\a\\ab\\pyloros.dll"), coreSha,
                Path.of("C:\\a\\.x\\pyloros_jni.dll"), bridgeSha));

        // Resolution failure.
        failResolve.set(true);
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("C:\\Junction\\pyloros.dll"), coreSha,
                Path.of("C:\\Junction\\pyloros_jni.dll"), bridgeSha));
        failResolve.set(false);

        // Post-resolution UNC (symlink to network share) must be refused.
        resolvedCore.set(Path.of("\\\\evil\\share\\pyloros.dll"));
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("C:\\Junction\\pyloros.dll"), coreSha,
                Path.of("C:\\Junction\\pyloros_jni.dll"), bridgeSha));

        // Post-resolution non-drive path must be refused.
        resolvedCore.set(Path.of("/unix/pyloros.dll"));
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("C:\\Junction\\pyloros.dll"), coreSha,
                Path.of("C:\\Junction\\pyloros_jni.dll"), bridgeSha));

        // Post-resolution different directories must be refused.
        resolvedCore.set(Path.of("C:\\DirA\\pyloros.dll"));
        resolvedBridge.set(Path.of("C:\\DirB\\pyloros_jni.dll"));
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("C:\\Junction\\pyloros.dll"), coreSha,
                Path.of("C:\\Junction\\pyloros_jni.dll"), bridgeSha));

        // Non-regular core file refused before loading bridge.
        resolvedCore.set(Path.of("C:\\Trusted\\pyloros.dll"));
        resolvedBridge.set(Path.of("C:\\Trusted\\pyloros_jni.dll"));
        coreIsRegular.set(false);
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("C:\\Junction\\pyloros.dll"), coreSha,
                Path.of("C:\\Junction\\pyloros_jni.dll"), bridgeSha));
        assertFalse(loader.isBridgeChannelOpen());
        loader.closeHeldChannelForTests();

        // Reading from a closed/unreadable channel turns IOException into SecurityException.
        NativeLibraries.Loader ioLoader = new NativeLibraries.Loader(new NativeLibraries.Ops() {
            @Override
            public boolean isWindows() {
                return true;
            }

            @Override
            public Path toRealPath(Path path) {
                return path;
            }

            @Override
            public boolean isRegularFile(Path path) {
                return true;
            }

            @Override
            public FileChannel openNoShare(Path path) throws IOException {
                FileChannel ch = FileChannel.open(realBridge, StandardOpenOption.READ);
                ch.close();
                return ch;
            }

            @Override
            public void loadLibrary(String path) {
                // Not reached.
            }

            @Override
            public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
                return NativeLibraries.WIN_OK;
            }
        });
        assertThrows(SecurityException.class, () -> ioLoader.load(
                Path.of("C:\\Trusted\\pyloros.dll"), coreSha,
                Path.of("C:\\Trusted\\pyloros_jni.dll"), bridgeSha));
    }

    @Test
    void preLoadDigestMismatchAllowsRetryAndHoldsBridgeChannelAcrossSuccess(@TempDir Path dir) throws Exception {
        Path realCore = dir.resolve("pyloros.dll");
        Path realBridge = dir.resolve("pyloros_jni.dll");
        byte[] coreBytes = "windows-core-binary".getBytes(StandardCharsets.UTF_8);
        byte[] bridgeBytes = "windows-bridge-binary".getBytes(StandardCharsets.UTF_8);
        Files.write(realCore, coreBytes);
        Files.write(realBridge, bridgeBytes);
        String coreSha = sha256(coreBytes);
        String bridgeSha = sha256(bridgeBytes);

        List<String> events = new ArrayList<>();
        AtomicReference<FileChannel> lastCoreChannel = new AtomicReference<>();
        AtomicReference<FileChannel> lastBridgeChannel = new AtomicReference<>();
        AtomicBoolean failOpenCore = new AtomicBoolean(false);
        AtomicBoolean failSystemLoad = new AtomicBoolean(false);

        NativeLibraries.Ops ops = new NativeLibraries.Ops() {
            @Override
            public boolean isWindows() {
                return true;
            }

            @Override
            public Path toRealPath(Path path) {
                return path.toString().endsWith("pyloros_jni.dll")
                        ? Path.of("C:\\Program Files\\Pyloros\\pyloros_jni.dll")
                        : Path.of("C:\\Program Files\\Pyloros\\pyloros.dll");
            }

            @Override
            public boolean isRegularFile(Path path) {
                return true;
            }

            @Override
            public FileChannel openNoShare(Path path) throws IOException {
                if (!path.toString().endsWith("pyloros_jni.dll") && failOpenCore.get()) {
                    throw new IOException("sharing violation");
                }
                Path backing = path.toString().endsWith("pyloros_jni.dll") ? realBridge : realCore;
                FileChannel ch = FileChannel.open(backing, StandardOpenOption.READ);
                if (path.toString().endsWith("pyloros_jni.dll")) {
                    lastBridgeChannel.set(ch);
                } else {
                    lastCoreChannel.set(ch);
                }
                return ch;
            }

            @Override
            public void loadLibrary(String path) {
                events.add("load:" + path);
                if (failSystemLoad.get()) {
                    throw new UnsatisfiedLinkError("simulated System.load failure");
                }
            }

            @Override
            public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
                // Both Java channels MUST remain open throughout loadCore!
                assertTrue(lastBridgeChannel.get().isOpen(), "bridge channel closed before loadCore");
                assertTrue(lastCoreChannel.get().isOpen(), "core channel closed before loadCore");
                events.add("loadCore:" + bridgePath + "|" + corePath);
                return NativeLibraries.WIN_OK;
            }
        };

        NativeLibraries.Loader loader = new NativeLibraries.Loader(ops);
        Path libPath = Path.of("C:\\Junction\\pyloros.dll");
        Path bridgePath = Path.of("C:\\Junction\\pyloros_jni.dll");
        try {
            assertThrows(IllegalStateException.class, loader::requireLoaded);

            // 1. Wrong bridge digest -> refused before System.load, channel closed, retryable.
            assertThrows(SecurityException.class,
                    () -> loader.load(libPath, coreSha, bridgePath, "00".repeat(32)));
            assertTrue(events.isEmpty(), "System.load must not run on wrong bridge digest");
            assertFalse(lastBridgeChannel.get().isOpen());

            // 2. Wrong core digest -> refused before System.load (Astra requirement), both closed, retryable.
            assertThrows(SecurityException.class,
                    () -> loader.load(libPath, "00".repeat(32), bridgePath, bridgeSha));
            assertTrue(events.isEmpty(), "System.load must not run on wrong core digest");
            assertFalse(lastBridgeChannel.get().isOpen());
            assertFalse(lastCoreChannel.get().isOpen());

            // 3. Sharing violation (e.g. live writable mapping) on core -> refused before System.load, retryable.
            failOpenCore.set(true);
            assertThrows(SecurityException.class,
                    () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
            assertTrue(events.isEmpty());
            assertFalse(lastBridgeChannel.get().isOpen());
            failOpenCore.set(false);

            // 4. System.load itself fails before loading bridge -> not poisoned, retryable.
            failSystemLoad.set(true);
            assertThrows(UnsatisfiedLinkError.class,
                    () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
            assertFalse(lastBridgeChannel.get().isOpen());
            assertFalse(lastCoreChannel.get().isOpen());
            failSystemLoad.set(false);
            events.clear();

            // 5. Retry with valid digests succeeds; bridge stays open, core channel closed after loadCore.
            loader.load(libPath, coreSha, bridgePath, bridgeSha);
            loader.requireLoaded();
            assertEquals(List.of(
                    "load:C:\\Program Files\\Pyloros\\pyloros_jni.dll",
                    "loadCore:C:\\Program Files\\Pyloros\\pyloros_jni.dll|C:\\Program Files\\Pyloros\\pyloros.dll"),
                    events);
            assertTrue(loader.isBridgeChannelOpen(), "bridge channel must stay open for JVM life");
            assertFalse(lastCoreChannel.get().isOpen(), "Java core pre-check handle closes after loadCore");

            // 6. Idempotent repeat call succeeds; different path or digest throws IllegalStateException.
            loader.load(libPath, coreSha, bridgePath, bridgeSha);
            assertThrows(IllegalStateException.class,
                    () -> loader.load(libPath, "ff".repeat(32), bridgePath, bridgeSha));
            assertThrows(IllegalStateException.class,
                    () -> loader.load(libPath, coreSha, bridgePath, "ff".repeat(32)));
            assertThrows(IllegalStateException.class,
                    () -> loader.load(Path.of("C:\\Other\\pyloros.dll"), coreSha, bridgePath, bridgeSha));
            assertThrows(IllegalStateException.class,
                    () -> loader.load(libPath, coreSha, Path.of("C:\\Other\\pyloros_jni.dll"), bridgeSha));
        } finally {
            loader.closeHeldChannelForTests();
        }
        assertFalse(loader.isBridgeChannelOpen());
    }

    @Test
    void postLoadFailurePoisonsLoaderPermanently(@TempDir Path dir) throws Exception {
        Path realCore = dir.resolve("pyloros.dll");
        Path realBridge = dir.resolve("pyloros_jni.dll");
        byte[] coreBytes = "core".getBytes(StandardCharsets.UTF_8);
        byte[] bridgeBytes = "bridge".getBytes(StandardCharsets.UTF_8);
        Files.write(realCore, coreBytes);
        Files.write(realBridge, bridgeBytes);
        String coreSha = sha256(coreBytes);
        String bridgeSha = sha256(bridgeBytes);

        for (int failCode : new int[] { -6, NativeLibraries.WIN_ERR_LOAD,
                NativeLibraries.WIN_ERR_SYMBOL, NativeLibraries.WIN_ERR_ABI }) {
            AtomicInteger loadCoreCalls = new AtomicInteger();
            NativeLibraries.Ops ops = new NativeLibraries.Ops() {
                @Override
                public boolean isWindows() {
                    return true;
                }

                @Override
                public Path toRealPath(Path path) {
                    return path;
                }

                @Override
                public boolean isRegularFile(Path path) {
                    return true;
                }

                @Override
                public FileChannel openNoShare(Path path) throws IOException {
                    Path backing = path.toString().endsWith("pyloros_jni.dll") ? realBridge : realCore;
                    return FileChannel.open(backing, StandardOpenOption.READ);
                }

                @Override
                public void loadLibrary(String path) {
                    // Bridge loaded into JVM.
                }

                @Override
                public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
                    loadCoreCalls.incrementAndGet();
                    return failCode;
                }
            };
            NativeLibraries.Loader loader = new NativeLibraries.Loader(ops);
            Path libPath = Path.of("C:\\Trusted\\pyloros.dll");
            Path bridgePath = Path.of("C:\\Trusted\\pyloros_jni.dll");
            Class<? extends Throwable> expectedType =
                    (failCode == NativeLibraries.WIN_ERR_ABI || failCode == NativeLibraries.WIN_ERR_LOAD
                            || failCode == NativeLibraries.WIN_ERR_SYMBOL)
                            ? UnsatisfiedLinkError.class
                            : SecurityException.class;
            assertThrows(expectedType, () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
            assertEquals(1, loadCoreCalls.get());
            assertFalse(loader.isBridgeChannelOpen());
            assertThrows(IllegalStateException.class, loader::requireLoaded);
            // Any subsequent attempt is refused permanently without touching native code again.
            assertThrows(SecurityException.class,
                    () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
            assertEquals(1, loadCoreCalls.get());
        }
    }
}
