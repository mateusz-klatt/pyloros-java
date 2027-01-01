package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class BundledNativesTest {
    private static final String LINUX = "linux-x86_64";
    private static final byte[] LIBRARY = "library".getBytes(StandardCharsets.UTF_8);
    private static final byte[] BRIDGE = "bridge".getBytes(StandardCharsets.UTF_8);

    private Path scratch;

    @BeforeEach
    void createPrivateDirectory() throws IOException {
        // Next to the native build: unlike the temporary directory, its parents are protected.
        scratch = Files.createDirectory(TestNatives.dir().resolveSibling(".pyloros-bundle-" + UUID.randomUUID()));
        if (TestNatives.windows()) {
            TestNatives.restrictWindowsDirectory(scratch);
        } else {
            Files.setPosixFilePermissions(scratch, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @AfterEach
    void removePrivateDirectory() throws IOException {
        try (var walk = Files.walk(scratch)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "Linux, amd64, linux-x86_64", "Linux, aarch64, linux-aarch64", "Mac OS X, aarch64, macos-aarch64",
        "Mac OS X, x86_64, macos-x86_64", "Windows Server 2022, amd64, windows-x86_64", "Some OS, riscv64, some_os-riscv64",
    })
    void namesThePlatform(String os, String arch, String expected) {
        assertEquals(expected, BundledNatives.platform(os, arch));
    }

    @ParameterizedTest
    @CsvSource({
        "linux-x86_64, libpyloros.so, libpyloros_jni.so",
        "macos-aarch64, libpyloros.dylib, libpyloros_jni.dylib",
        "windows-x86_64, pyloros.dll, pyloros_jni.dll",
    })
    void extractsBothFilesOnce(String platform, String library, String bridge) throws Exception {
        Map<String, byte[]> resources = bundle(platform, library, LIBRARY, bridge, BRIDGE);
        BundledNatives first = extract(platform, resources);
        assertEquals(library, first.library().getFileName().toString());
        assertEquals(bridge, first.bridge().getFileName().toString());
        assertEquals(scratch, first.library().getParent().getParent());
        assertArrayEquals(LIBRARY, Files.readAllBytes(first.library()));
        assertArrayEquals(BRIDGE, Files.readAllBytes(first.bridge()));
        assertNoPartialFiles();

        // The second start needs the digests only and does not write the files again.
        resources.keySet().removeIf(name -> name.startsWith("natives/"));
        assertEquals(first, extract(platform, resources));
    }

    @Test
    void keepsAnotherVersionInItsOwnDirectory() throws Exception {
        BundledNatives first = extract(LINUX, linuxBundle(LIBRARY));
        BundledNatives second = extract(LINUX, linuxBundle("new library".getBytes(StandardCharsets.UTF_8)));
        assertFalse(first.library().getParent().equals(second.library().getParent()));
        assertArrayEquals(LIBRARY, Files.readAllBytes(first.library()));
    }

    @Test
    void refusesAPlatformWithoutDigests() throws Exception {
        assertThrows(UnsupportedOperationException.class, () -> extract(LINUX, Map.of()));
        Map<String, byte[]> resources = linuxBundle(LIBRARY);
        assertThrows(UnsupportedOperationException.class, () -> extract("linux-riscv64", resources));
        resources.put(BundledNatives.DIGESTS, (LINUX + ".library=" + sha256(LIBRARY)).getBytes(StandardCharsets.UTF_8));
        assertThrows(UnsupportedOperationException.class, () -> extract(LINUX, resources));
    }

    @Test
    void refusesAMissingOrChangedLibrary() throws Exception {
        Map<String, byte[]> resources = linuxBundle(LIBRARY);
        String library = "natives/" + LINUX + "/libpyloros.so";
        resources.put(library, BRIDGE);
        assertThrows(SecurityException.class, () -> extract(LINUX, resources));
        resources.remove(library);
        assertThrows(IllegalStateException.class, () -> extract(LINUX, resources));
        try (var files = Files.walk(scratch)) {
            assertEquals(List.of(), files.filter(Files::isRegularFile).toList());
        }
    }

    @Test
    void reportsUnreadableDigestsAndAnUnusableDirectory() throws Exception {
        InputStream broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("broken");
            }
        };
        assertThrows(UncheckedIOException.class, () -> BundledNatives.extract(scratch, LINUX, name -> broken));
        Map<String, byte[]> resources = linuxBundle(LIBRARY);
        Path missing = scratch.resolve("missing");
        assertThrows(UncheckedIOException.class,
                () -> BundledNatives.extract(missing, LINUX, name -> open(resources, name)));
    }

    @Test
    void keepsTheFileOfAnotherProcessWhenTheMoveFails() throws Exception {
        Path missingPart = scratch.resolve("missing.part");
        Path target = scratch.resolve("libpyloros.so");
        assertThrows(IOException.class, () -> BundledNatives.moveIntoPlace(missingPart, target));
        Files.write(target, LIBRARY);
        BundledNatives.moveIntoPlace(missingPart, target);
        assertArrayEquals(LIBRARY, Files.readAllBytes(target));
    }

    @Test
    void setsPermissionsOnlyWhereTheFileSystemHasThem() throws Exception {
        Path jar = scratch.resolve("empty.jar");
        writeJar(jar, Map.of("entry", LIBRARY));
        try (FileSystem zip = FileSystems.newFileSystem(jar)) {
            assertEquals(0, BundledNatives.permissions(zip.getPath("/file"), "rw-r--r--").length);
        }
        assertEquals(TestNatives.windows() ? 0 : 1, BundledNatives.permissions(scratch, "rw-r--r--").length);
    }

    @Test
    void checksTheDirectoryBeforeItWritesAnything() {
        Path relative = Path.of("natives");
        assertThrows(IllegalArgumentException.class, () -> NativeLibraries.loadBundled(relative));
        Path dotted = scratch.resolve("..").resolve(scratch.getFileName());
        assertThrows(IllegalArgumentException.class, () -> NativeLibraries.loadBundled(dotted));
        assertThrows(IllegalArgumentException.class,
                () -> NativeLibraries.checkBundleDirectory(relative, true, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS));
        assertThrows(SecurityException.class,
                () -> NativeLibraries.checkBundleDirectory(
                        Path.of("C:\\pyloros-nonexistent-" + UUID.randomUUID()),
                        true, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void refusesADirectoryThatOthersCanChange() throws Exception {
        Files.setPosixFilePermissions(scratch, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertThrows(SecurityException.class, () -> NativeLibraries.loadBundled(scratch));
        try (var files = Files.list(scratch)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void comparesTheNamesOfTheOwnersWithoutProc() throws Exception {
        Path none = scratch.resolve("no-proc");
        for (String trusted : List.of("root", System.getProperty("user.name"))) {
            assertTrue(NativeLibraries.isOwnerTrusted(scratch, trusted, none));
        }
        assertFalse(NativeLibraries.isOwnerTrusted(scratch, "somebody-else", none));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void comparesTheUserIdsWithTheOwnerOfTheProcess() throws Exception {
        // Any directory can stand for the process: this one for the current user, "/" for root.
        assertTrue(NativeLibraries.isOwnerTrusted(scratch, "somebody-else", scratch));
        assertTrue(NativeLibraries.isOwnerTrusted(Path.of("/"), "somebody-else", scratch));
        NativeLibraries.checkNotWritableByOthers(scratch, scratch);
        SecurityException refusal = assertThrows(SecurityException.class,
                () -> NativeLibraries.checkNotWritableByOthers(scratch, Path.of("/")));
        assertEquals("library location has an untrusted owner", refusal.getMessage());
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void comparesTheUserIdsOfTheOwnersWithProc() throws Exception {
        // The name does not count here. The root directory stands for a process of root.
        assertTrue(NativeLibraries.isOwnerTrusted(scratch, "somebody-else", Path.of("/proc/self")));
        assertTrue(NativeLibraries.isOwnerTrusted(Path.of("/"), "somebody-else", Path.of("/proc/self")));
        boolean runsAsRoot = Files.getAttribute(scratch, "unix:uid").equals(0);
        assertEquals(runsAsRoot, NativeLibraries.isOwnerTrusted(scratch, "root", Path.of("/")));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void checksTheDirectoriesAboveAlsoBehindALink() throws Exception {
        Path open = Files.createDirectory(scratch.resolve("open"));
        Path libraries = Files.createDirectory(open.resolve("libraries"));
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
        Files.setPosixFilePermissions(libraries, PosixFilePermissions.fromString("rwx------"));
        Path behindLink = Files.createSymbolicLink(scratch.resolve("link"), open).resolve("libraries");
        NativeLibraries.checkBundleDirectory(libraries, false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS);
        if (OS.MAC.isCurrentOs()) {
            // Linux refuses every link: by its permissions, everybody may write to it.
            NativeLibraries.checkBundleDirectory(behindLink, false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS);
        }
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        for (Path refused : List.of(libraries, behindLink)) {
            assertThrows(SecurityException.class, () -> NativeLibraries.checkBundleDirectory(
                    refused, false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS));
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void checksPreExistingBundleSubdirectoryBeforeWriting() throws Exception {
        Map<String, byte[]> resources = linuxBundle(LIBRARY);
        BundledNatives first = NativeLibraries.extractBundled(
                scratch, LINUX, name -> open(resources, name), false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS);
        BundledNatives second = NativeLibraries.extractBundled(
                scratch, LINUX, name -> open(resources, name), false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS);
        assertEquals(first, second);

        Path targetDir = first.library().getParent();
        Files.delete(first.library());
        Files.delete(first.bridge());
        Files.setPosixFilePermissions(targetDir, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertThrows(SecurityException.class, () -> NativeLibraries.extractBundled(
                scratch, LINUX, name -> open(resources, name), false, NativeLibraries.DEFAULT_WINDOWS_DIR_OPS));
        try (var files = Files.list(targetDir)) {
            assertEquals(0, files.count());
        }

        // A newly created target directory is also verified before any file is written into it.
        Path freshParent = Files.createDirectory(scratch.resolve("fresh-parent"));
        Files.setPosixFilePermissions(freshParent, PosixFilePermissions.fromString("rwx------"));
        assertThrows(SecurityException.class, () -> BundledNatives.extract(
                freshParent, LINUX, name -> open(resources, name),
                created -> {
                    throw new SecurityException("refused newly created target");
                }));
        try (var files = Files.walk(freshParent)) {
            assertEquals(List.of(), files.filter(Files::isRegularFile).toList());
        }
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void refusesWindowsDirectoryWithEmptyDaclBeforeWriting() throws Exception {
        Path sub = Files.createDirectory(scratch.resolve("empty-dacl"));
        AclFileAttributeView view = Files.getFileAttributeView(sub, AclFileAttributeView.class);
        List<AclEntry> saved = view.getAcl();
        try {
            view.setAcl(List.of());
            assertThrows(SecurityException.class, () -> NativeLibraries.loadBundled(sub));
        } finally {
            view.setAcl(saved);
        }
        try (var files = Files.list(sub)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void refusesWindowsJunctionDirectoryBeforeWriting() throws Exception {
        Path real = Files.createDirectory(scratch.resolve("real-target"));
        Path link = scratch.resolve("junction-link");
        TestNatives.createWindowsJunction(link, real);
        try {
            assertThrows(SecurityException.class, () -> NativeLibraries.loadBundled(link));
        } finally {
            Files.deleteIfExists(link);
        }
        try (var files = Files.list(real)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void refusesWindowsDirectoryWritableByBroadGroupBeforeWriting() throws Exception {
        for (String sidGrant : List.of("*S-1-1-0:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)M", "*S-1-5-11:(OI)(CI)M")) {
            Path sub = Files.createDirectory(scratch.resolve("broad-" + UUID.randomUUID()));
            TestNatives.grantWindowsDirectory(sub, sidGrant);
            AclFileAttributeView view = Files.getFileAttributeView(sub, AclFileAttributeView.class);
            boolean hasEnglishBroad = view.getAcl().stream()
                    .anyMatch(e -> NativeLibraries.isBroadWindowsPrincipal(e.principal()));
            if ("true".equalsIgnoreCase(System.getenv("GITHUB_ACTIONS"))) {
                assertTrue(hasEnglishBroad,
                        "Expected English Windows CI broad principal for " + sidGrant + " in " + view.getAcl());
            } else {
                Assumptions.assumeTrue(hasEnglishBroad,
                        "Localized Windows broad-group name; native loadCore SID check still enforces");
            }
            assertThrows(SecurityException.class, () -> NativeLibraries.loadBundled(sub));
            try (var files = Files.list(sub)) {
                assertEquals(0, files.count());
            }
        }
    }

    @Test
    @Tag("mock") // the probe opens a config path that only the test double accepts
    void loadsFromANativesJarAndRefusesAChangedFile() throws Exception {
        String platform = BundledNatives.platform(System.getProperty("os.name"), System.getProperty("os.arch"));
        Path jar = scratch.resolve("natives.jar");
        writeJar(jar, bundle(platform,
                TestNatives.library().getFileName().toString(), Files.readAllBytes(TestNatives.library()),
                TestNatives.bridge().getFileName().toString(), Files.readAllBytes(TestNatives.bridge())));
        String classPath = System.getProperty("java.class.path") + File.pathSeparator + jar;
        assertEquals("probe ok", FreshJvmTest.runWith(classPath, "bundled-load", null, scratch.toString()));
        // A new process uses the extracted files.
        assertEquals("probe ok", FreshJvmTest.runWith(classPath, "bundled-load", null, scratch.toString()));

        Path extracted;
        try (var files = Files.walk(scratch)) {
            extracted = files.filter(p -> p.endsWith(TestNatives.library().getFileName())).findFirst().orElseThrow();
        }
        Files.write(extracted, LIBRARY);
        assertEquals("probe ok", FreshJvmTest.runWith(classPath, "bundled-refuse", null, scratch.toString()));
    }

    @Test
    void testStagingKeepsDirectoriesOfRunningProcesses() {
        long pid = ProcessHandle.current().pid();
        assertFalse(TestNatives.isStaleStageDir(Path.of(".pyloros-java-test-" + pid + "-x")));
        assertTrue(TestNatives.isStaleStageDir(Path.of(".pyloros-java-test-" + Long.MAX_VALUE / 100 + "-x")));
        assertFalse(TestNatives.isStaleStageDir(Path.of("other")));
    }

    private BundledNatives extract(String platform, Map<String, byte[]> resources) {
        return BundledNatives.extract(scratch, platform, name -> open(resources, name));
    }

    private static InputStream open(Map<String, byte[]> resources, String name) {
        byte[] content = resources.get(name);
        return content == null ? null : new ByteArrayInputStream(content);
    }

    private static Map<String, byte[]> linuxBundle(byte[] library) throws Exception {
        return bundle(LINUX, "libpyloros.so", library, "libpyloros_jni.so", BRIDGE);
    }

    private static Map<String, byte[]> bundle(String platform, String library, byte[] libraryContent,
                                              String bridge, byte[] bridgeContent) throws Exception {
        Map<String, byte[]> resources = new HashMap<>();
        resources.put(BundledNatives.DIGESTS, (platform + ".library=" + sha256(libraryContent) + "\n"
                + platform + ".bridge=" + sha256(bridgeContent) + "\n").getBytes(StandardCharsets.UTF_8));
        resources.put("natives/" + platform + "/" + library, libraryContent);
        resources.put("natives/" + platform + "/" + bridge, bridgeContent);
        return resources;
    }

    private static void writeJar(Path jar, Map<String, byte[]> resources) throws IOException {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (Map.Entry<String, byte[]> resource : resources.entrySet()) {
                out.putNextEntry(new JarEntry("ie/klatt/pyloros/" + resource.getKey()));
                out.write(resource.getValue());
                out.closeEntry();
            }
        }
    }

    private static String sha256(byte[] content) {
        return HexFormat.of().formatHex(NativeLibraries.newSha256().digest(content));
    }

    private void assertNoPartialFiles() throws IOException {
        try (var files = Files.walk(scratch)) {
            assertTrue(files.noneMatch(p -> p.toString().endsWith(".part")));
        }
    }
}
