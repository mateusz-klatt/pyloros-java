package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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

    /**
     * Stubs {@link Path} with an exact raw {@link Path#toString()} so prefix and
     * non-drive checks inside {@code load(Path, ...)} execute identically on Windows
     * (where {@code WindowsPathParser} strips {@code \\?\} or rejects {@code ?}).
     */
    private static Path rawPath(String raw, boolean normalized) {
        return (Path) Proxy.newProxyInstance(
                Path.class.getClassLoader(),
                new Class<?>[] { Path.class },
                (proxy, method, args) -> switch (method.getName()) {
                    case "toString" -> raw;
                    case "normalize" -> normalized ? proxy : rawPath("C:\\Normalized\\pyloros.dll", true);
                    case "equals" -> proxy == args[0];
                    case "hashCode" -> System.identityHashCode(proxy);
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    @Test
    void osNameDetectionRejectsDarwinAndMatchesWindowsOnly() {
        assertFalse(NativeLibraries.isWindowsOsName(null));
        assertFalse(NativeLibraries.isWindowsOsName(""));
        assertFalse(NativeLibraries.isWindowsOsName("Darwin"));
        assertFalse(NativeLibraries.isWindowsOsName("darwin"));
        assertFalse(NativeLibraries.isWindowsOsName("Mac OS X"));
        assertFalse(NativeLibraries.isWindowsOsName("Linux"));
        assertFalse(NativeLibraries.isWindowsOsName("FreeBSD"));
        assertTrue(NativeLibraries.isWindowsOsName("Windows 11"));
        assertTrue(NativeLibraries.isWindowsOsName("Windows Server 2022"));
        assertTrue(NativeLibraries.isWindowsOsName("windows 10"));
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
        assertFalse(NativeLibraries.isWindowsDriveAbsolutePath("C:\\pyloros\\pyloros.dll:ads"));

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
        assertEquals(dir.toRealPath(), NativeLibraries.DEFAULT_WINDOWS_DIR_OPS.toRealPath(dir));
        assertTrue(NativeLibraries.DEFAULT_WINDOWS_DIR_OPS.isRealDirectory(dir));
        assertFalse(NativeLibraries.DEFAULT_WINDOWS_DIR_OPS.isRealDirectory(file));
        if (TestNatives.windows()) {
            try (FileChannel ch = NativeLibraries.DEFAULT_OPS.openNoShare(file)) {
                assertTrue(ch.isOpen());
                assertThrows(FileSystemException.class, () -> Files.writeString(file, "other"));
                assertThrows(FileSystemException.class, () -> Files.move(file, dir.resolve("moved.bin")));
                assertThrows(FileSystemException.class, () -> Files.delete(file));
                assertEquals("probe", Files.readString(file));
            }
            // A program that already writes to the file blocks the loader.
            try (FileChannel writer = FileChannel.open(file, StandardOpenOption.WRITE)) {
                assertTrue(writer.isOpen());
                assertThrows(FileSystemException.class, () -> NativeLibraries.DEFAULT_OPS.openNoShare(file));
            }
            NativeLibraries.WindowsDirectoryAcl acl = NativeLibraries.DEFAULT_WINDOWS_DIR_OPS.readWindowsDirectoryAcl(dir);
            assertNotNull(acl);
            assertNotNull(acl.owner());
            assertFalse(acl.entries().isEmpty());
        } else {
            assertThrows(UnsupportedOperationException.class,
                    () -> NativeLibraries.DEFAULT_OPS.openNoShare(file));
            assertNull(NativeLibraries.DEFAULT_WINDOWS_DIR_OPS.readWindowsDirectoryAcl(dir));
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

        // Input validation: UNC, \\?\UNC\ (JDK 17 InvalidPathException or JDK 21 UNC SecurityException),
        // \\?\ drive path (JDK 17 InvalidPathException or JDK 21 stripped drive path), raw prefix stubs,
        // relative, dot segments, mismatched parent.
        assertThrows(SecurityException.class, () -> loader.load(
                Path.of("\\\\server\\share\\pyloros.dll"), coreSha,
                Path.of("\\\\server\\share\\pyloros_jni.dll"), bridgeSha));
        try {
            Path uncExtLib = Path.of("\\\\?\\UNC\\server\\share\\pyloros.dll");
            Path uncExtBridge = Path.of("\\\\?\\UNC\\server\\share\\pyloros_jni.dll");
            assertThrows(SecurityException.class,
                    () -> loader.load(uncExtLib, coreSha, uncExtBridge, bridgeSha));
        } catch (InvalidPathException expectedOnJdk17) {
            // JDK 17 WindowsPathParser rejects '?' before NativeLibraries.load.
        }
        try {
            Path extDriveLib = Path.of("\\\\?\\C:\\Trusted\\..\\Trusted\\pyloros.dll");
            Path extDriveBridge = Path.of("\\\\?\\C:\\Trusted\\pyloros_jni.dll");
            if (extDriveLib.toString().startsWith("\\\\?\\")) {
                assertThrows(SecurityException.class,
                        () -> loader.load(extDriveLib, coreSha, extDriveBridge, bridgeSha));
            } else {
                // JDK 21 stripped \\?\ to C:\Trusted\..\Trusted\pyloros.dll -> checked as regular path.
                assertThrows(IllegalArgumentException.class,
                        () -> loader.load(extDriveLib, coreSha, extDriveBridge, bridgeSha));
            }
        } catch (InvalidPathException expectedOnJdk17) {
            // JDK 17 WindowsPathParser rejects '?' before NativeLibraries.load.
        }
        assertThrows(SecurityException.class, () -> loader.load(
                rawPath("\\\\?\\C:\\Trusted\\pyloros.dll", true), coreSha,
                rawPath("\\\\?\\C:\\Trusted\\pyloros_jni.dll", true), bridgeSha));
        assertThrows(SecurityException.class, () -> loader.load(
                rawPath("\\\\.\\C:\\Trusted\\pyloros.dll", true), coreSha,
                rawPath("\\\\.\\C:\\Trusted\\pyloros_jni.dll", true), bridgeSha));
        assertThrows(SecurityException.class, () -> loader.load(
                rawPath("\\??\\C:\\Trusted\\pyloros.dll", true), coreSha,
                rawPath("\\??\\C:\\Trusted\\pyloros_jni.dll", true), bridgeSha));
        assertThrows(IllegalArgumentException.class, () -> loader.load(
                rawPath("C:\\Trusted\\pyloros.dll", false), coreSha,
                rawPath("C:\\Trusted\\pyloros_jni.dll", true), bridgeSha));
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
        resolvedCore.set(rawPath("/unix/pyloros.dll", true));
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

            // 5. Retry with valid digests succeeds; bridge stays open, core channel closes after loadCore.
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

            // isBridgeChannelOpen looks at the channel itself, so the checks above mean something.
            lastBridgeChannel.get().close();
            assertFalse(loader.isBridgeChannelOpen());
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

        for (int failCode : new int[] { NativeLibraries.WIN_ERR_PATH, NativeLibraries.WIN_ERR_ACL, -9,
                NativeLibraries.WIN_ERR_LOAD, NativeLibraries.WIN_ERR_SYMBOL, NativeLibraries.WIN_ERR_ABI }) {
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
            try {
                Throwable thrown = assertThrows(expectedType,
                        () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
                if (failCode == NativeLibraries.WIN_ERR_PATH) {
                    assertTrue(thrown.getMessage().contains("local disk"), thrown.getMessage());
                }
                if (failCode == NativeLibraries.WIN_ERR_ACL) {
                    assertTrue(thrown.getMessage().contains("parent chain"), thrown.getMessage());
                }
                assertEquals(1, loadCoreCalls.get());
                assertTrue(loader.isBridgeChannelOpen(),
                        "bridge channel must stay open once System.load succeeds, even on loadCore refusal");
                assertThrows(IllegalStateException.class, loader::requireLoaded);
                // Any subsequent attempt is refused permanently without touching native code again.
                assertThrows(SecurityException.class,
                        () -> loader.load(libPath, coreSha, bridgePath, bridgeSha));
                assertEquals(1, loadCoreCalls.get());
            } finally {
                loader.closeHeldChannelForTests();
            }
        }
    }

    @Test
    void coreChannelCloseErrorAfterReadyDoesNotDivergeJavaFromJni(@TempDir Path dir) throws Exception {
        Path realCore = dir.resolve("pyloros.dll");
        Path realBridge = dir.resolve("pyloros_jni.dll");
        byte[] coreBytes = "core-close-test".getBytes(StandardCharsets.UTF_8);
        byte[] bridgeBytes = "bridge-close-test".getBytes(StandardCharsets.UTF_8);
        Files.write(realCore, coreBytes);
        Files.write(realBridge, bridgeBytes);
        String coreSha = sha256(coreBytes);
        String bridgeSha = sha256(bridgeBytes);

        NativeLibraries.Loader loader = new NativeLibraries.Loader(new NativeLibraries.Ops() {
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
                if (path.toString().endsWith("pyloros_jni.dll")) {
                    return FileChannel.open(realBridge, StandardOpenOption.READ);
                }
                return new FailingCloseFileChannel(FileChannel.open(realCore, StandardOpenOption.READ));
            }

            @Override
            public void loadLibrary(String path) {
                // Bridge loaded.
            }

            @Override
            public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
                return NativeLibraries.WIN_OK;
            }
        });
        try {
            loader.load(Path.of("C:\\Trusted\\pyloros.dll"), coreSha,
                    Path.of("C:\\Trusted\\pyloros_jni.dll"), bridgeSha);
            loader.requireLoaded();
            assertTrue(loader.isBridgeChannelOpen());
        } finally {
            loader.closeHeldChannelForTests();
        }
    }

    private static UserPrincipal principal(String name) {
        return () -> name;
    }

    private static AclEntry aclEntry(AclEntryType type, String principalName,
                                     AclEntryPermission[] perms, AclEntryFlag... flags) {
        AclEntry.Builder builder = AclEntry.newBuilder()
                .setType(type)
                .setPrincipal(principal(principalName))
                .setPermissions(perms);
        if (flags.length > 0) {
            builder.setFlags(flags);
        }
        return builder.build();
    }

    private static BasicFileAttributes basicAttrs(boolean dir, boolean sym, boolean other) {
        return (BasicFileAttributes) Proxy.newProxyInstance(
                BasicFileAttributes.class.getClassLoader(),
                new Class<?>[] { BasicFileAttributes.class },
                (proxy, method, args) -> switch (method.getName()) {
                    case "isDirectory" -> dir;
                    case "isSymbolicLink" -> sym;
                    case "isOther" -> other;
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    @Test
    void windowsDirectoryAttributeAndAclViewHelpers() throws Exception {
        assertTrue(NativeLibraries.isRealDirectoryAttributes(basicAttrs(true, false, false)));
        assertFalse(NativeLibraries.isRealDirectoryAttributes(basicAttrs(false, false, false)));
        assertFalse(NativeLibraries.isRealDirectoryAttributes(basicAttrs(true, true, false)));
        assertFalse(NativeLibraries.isRealDirectoryAttributes(basicAttrs(true, false, true)));

        assertNull(NativeLibraries.readWindowsDirectoryAcl((AclFileAttributeView) null));
        UserPrincipal owner = principal("HOST\\alice");
        List<AclEntry> entries = List.of(aclEntry(
                AclEntryType.ALLOW, "HOST\\alice",
                new AclEntryPermission[] { AclEntryPermission.WRITE_DATA }));
        AclFileAttributeView stubView = (AclFileAttributeView) Proxy.newProxyInstance(
                AclFileAttributeView.class.getClassLoader(),
                new Class<?>[] { AclFileAttributeView.class },
                (proxy, method, args) -> switch (method.getName()) {
                    case "getOwner" -> owner;
                    case "getAcl" -> entries;
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        NativeLibraries.WindowsDirectoryAcl read = NativeLibraries.readWindowsDirectoryAcl(stubView);
        assertNotNull(read);
        assertEquals(owner, read.owner());
        assertEquals(entries, read.entries());

        assertTrue(NativeLibraries.isBroadWindowsPrincipal(null));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal(null)));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("   ")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("\\Everyone")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("Everyone")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("BUILTIN\\Users")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("BUILTIN\\Guests")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("NT AUTHORITY\\Authenticated Users")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("NT AUTHORITY\\INTERACTIVE")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("NT AUTHORITY\\NETWORK")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(principal("NT AUTHORITY\\ANONYMOUS LOGON")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(
                principal("APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES")));
        assertTrue(NativeLibraries.isBroadWindowsPrincipal(
                principal("APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES")));
        assertFalse(NativeLibraries.isBroadWindowsPrincipal(principal("BUILTIN\\Administrators")));
        assertFalse(NativeLibraries.isBroadWindowsPrincipal(principal("BUILTIN\\Administratorzy")));
        assertFalse(NativeLibraries.isBroadWindowsPrincipal(principal("ZARZADZANIE NT\\SYSTEM")));
        assertFalse(NativeLibraries.isBroadWindowsPrincipal(principal("\\Wszyscy")));
    }

    @Test
    void windowsPreWriteDirectoryCheckCoversChainAclsAndLocalizedPrincipals() {
        List<AclEntry> trustedEntries = List.of(
                aclEntry(AclEntryType.ALLOW, "HOST\\alice",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE }),
                aclEntry(AclEntryType.ALLOW, "BUILTIN\\Administrators",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.WRITE_ACL }),
                aclEntry(AclEntryType.ALLOW, "NT AUTHORITY\\SYSTEM",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.WRITE_OWNER }),
                // Localized Polish/German trusted principals must never be refused by Java.
                aclEntry(AclEntryType.ALLOW, "BUILTIN\\Administratorzy",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE }),
                aclEntry(AclEntryType.ALLOW, "VORDEFINIERT\\Administratoren",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA }),
                // Read-only broad-group entry and DENY entries are allowed.
                aclEntry(AclEntryType.ALLOW, "BUILTIN\\Users",
                        new AclEntryPermission[] { AclEntryPermission.READ_DATA, AclEntryPermission.EXECUTE }),
                aclEntry(AclEntryType.DENY, "Everyone",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE }),
                // Inherit-only without FILE_INHERIT/DIRECTORY_INHERIT applies to nothing.
                aclEntry(AclEntryType.ALLOW, "Everyone",
                        new AclEntryPermission[] { AclEntryPermission.WRITE_DATA },
                        AclEntryFlag.INHERIT_ONLY));

        // Ancestor C:\ mirrors default Windows root: Authenticated Users has (AD) and (OI)(CI)(IO)(M).
        NativeLibraries.WindowsDirectoryAcl rootAcl = new NativeLibraries.WindowsDirectoryAcl(
                principal("NT SERVICE\\TrustedInstaller"),
                List.of(
                        aclEntry(AclEntryType.ALLOW, "NT AUTHORITY\\SYSTEM",
                                new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE }),
                        aclEntry(AclEntryType.ALLOW, "NT AUTHORITY\\Authenticated Users",
                                new AclEntryPermission[] { AclEntryPermission.APPEND_DATA }),
                        aclEntry(AclEntryType.ALLOW, "NT AUTHORITY\\Authenticated Users",
                                new AclEntryPermission[] { AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE },
                                AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT, AclEntryFlag.INHERIT_ONLY)));
        NativeLibraries.WindowsDirectoryAcl trustedAcl = new NativeLibraries.WindowsDirectoryAcl(
                principal("HOST\\alice"), trustedEntries);

        Map<String, NativeLibraries.WindowsDirectoryAcl> acls = new HashMap<>();
        acls.put("c:\\users\\alice\\app", trustedAcl);
        acls.put("c:\\users\\alice", trustedAcl);
        acls.put("c:\\users", trustedAcl);
        acls.put("c:\\", rootAcl);

        AtomicReference<Path> resolvedPath = new AtomicReference<>(Path.of("C:\\Users\\Alice\\App"));
        AtomicBoolean failResolve = new AtomicBoolean(false);
        AtomicReference<String> nonDirPath = new AtomicReference<>();
        AtomicReference<String> ioFailPath = new AtomicReference<>();
        List<String> visited = new ArrayList<>();

        NativeLibraries.WindowsDirOps ops = new NativeLibraries.WindowsDirOps() {
            @Override
            public Path toRealPath(Path path) throws IOException {
                if (failResolve.get()) {
                    throw new IOException("missing");
                }
                return resolvedPath.get();
            }

            @Override
            public boolean isRealDirectory(Path path) throws IOException {
                String key = path.toString();
                visited.add(key);
                if (key.equals(ioFailPath.get())) {
                    throw new IOException("access denied");
                }
                return !key.equals(nonDirPath.get());
            }

            @Override
            public NativeLibraries.WindowsDirectoryAcl readWindowsDirectoryAcl(Path path) {
                return acls.get(path.toString().toLowerCase(Locale.ROOT));
            }
        };

        // 1. Exact-case valid user directory walks its chain once to C:\.
        assertDoesNotThrow(() -> NativeLibraries.checkBundleDirectory(
                Path.of("C:\\Users\\Alice\\App"), true, ops));
        assertEquals(List.of("C:\\Users\\Alice\\App", "C:\\Users\\Alice", "C:\\Users", "C:\\"), visited);

        // Case-different input walks both the supplied spelling and the resolved spelling (case-sensitive NTFS).
        visited.clear();
        assertDoesNotThrow(() -> NativeLibraries.checkBundleDirectory(
                Path.of("c:/users/alice/app"), true, ops));
        assertEquals(List.of(
                "c:\\users\\alice\\app", "c:\\users\\alice", "c:\\users", "c:\\",
                "C:\\Users\\Alice\\App", "C:\\Users\\Alice", "C:\\Users", "C:\\"), visited);

        // A junction whose target differs only by case is refused on the supplied spelling before extraction.
        nonDirPath.set("c:\\users\\alice\\app");
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("c:/users/alice/app"), ops));
        nonDirPath.set(null);

        // Existing Windows bundle target check passes the same way.
        assertDoesNotThrow(() -> NativeLibraries.checkExistingBundleTarget(
                Path.of("C:\\Users\\Alice\\App"), true, ops));

        // 2. Resolution failures: IOException, UNC, non-drive, junction/short-name mismatch.
        failResolve.set(true);
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));
        failResolve.set(false);

        resolvedPath.set(Path.of("\\\\evil\\share\\App"));
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));

        resolvedPath.set(rawPath("/unix/App", true));
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));

        resolvedPath.set(Path.of("C:\\Users\\Alice\\RealTarget"));
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));
        resolvedPath.set(Path.of("C:\\Users\\Alice\\App"));

        // 3. Non-directory / reparse point or unreadable ancestor fails closed.
        nonDirPath.set("C:\\Users\\Alice");
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));
        nonDirPath.set(null);

        ioFailPath.set("C:\\Users");
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));
        ioFailPath.set(null);

        // 4. Ancestor granting DELETE to broad group is refused.
        acls.put("c:\\users", new NativeLibraries.WindowsDirectoryAcl(
                principal("NT AUTHORITY\\SYSTEM"),
                List.of(aclEntry(AclEntryType.ALLOW, "BUILTIN\\Users",
                        new AclEntryPermission[] { AclEntryPermission.DELETE }))));
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkDirectoryWindows(Path.of("C:\\Users\\Alice\\App"), ops));
        acls.put("c:\\users", trustedAcl);

        // 5. Direct checkWindowsDirectoryAcl edge cases: null ACL, null owner, broad owner (\Everyone),
        //    null/empty entries (NULL DACL), null entry, AUDIT type, inherit-only child write, broad write.
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(null, true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(null, trustedEntries), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("\\Everyone"), trustedEntries), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"), null), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"), List.of()), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        Collections.singletonList(null)), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        List.of(aclEntry(AclEntryType.AUDIT, "HOST\\alice",
                                new AclEntryPermission[] { AclEntryPermission.READ_DATA }))), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        List.of(aclEntry(AclEntryType.ALLOW, "\\Everyone",
                                new AclEntryPermission[] { AclEntryPermission.WRITE_DATA }))), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        List.of(aclEntry(AclEntryType.ALLOW, "NT AUTHORITY\\Authenticated Users",
                                new AclEntryPermission[] { AclEntryPermission.APPEND_DATA }))), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        List.of(aclEntry(AclEntryType.ALLOW, "Everyone",
                                new AclEntryPermission[] { AclEntryPermission.WRITE_DATA },
                                AclEntryFlag.INHERIT_ONLY, AclEntryFlag.FILE_INHERIT))), true));
        assertThrows(SecurityException.class, () -> NativeLibraries.checkWindowsDirectoryAcl(
                new NativeLibraries.WindowsDirectoryAcl(principal("HOST\\alice"),
                        List.of(aclEntry(AclEntryType.ALLOW, "BUILTIN\\Users",
                                new AclEntryPermission[] { AclEntryPermission.APPEND_DATA },
                                AclEntryFlag.INHERIT_ONLY, AclEntryFlag.DIRECTORY_INHERIT))), true));
    }

    private static final class FailingCloseFileChannel extends FileChannel {
        private final FileChannel delegate;

        FailingCloseFileChannel(FileChannel delegate) {
            this.delegate = delegate;
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return delegate.read(dst);
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) throws IOException {
            return delegate.read(dsts, offset, length);
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            return delegate.write(src);
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) throws IOException {
            return delegate.write(srcs, offset, length);
        }

        @Override
        public long position() throws IOException {
            return delegate.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            delegate.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            return delegate.size();
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            delegate.truncate(size);
            return this;
        }

        @Override
        public void force(boolean metaData) throws IOException {
            delegate.force(metaData);
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) throws IOException {
            return delegate.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) throws IOException {
            return delegate.transferFrom(src, position, count);
        }

        @Override
        public int read(ByteBuffer dst, long position) throws IOException {
            return delegate.read(dst, position);
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            return delegate.write(src, position);
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            return delegate.map(mode, position, size);
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) throws IOException {
            return delegate.lock(position, size, shared);
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) throws IOException {
            return delegate.tryLock(position, size, shared);
        }

        @Override
        protected void implCloseChannel() throws IOException {
            delegate.close();
            throw new IOException("simulated close failure");
        }
    }
}
