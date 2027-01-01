package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What the loader accepts on Linux and macOS: owners, writable directories, links and path forms. */
@Tag("mock") // the probe opens a config path that only the test double accepts
@DisabledOnOs(OS.WINDOWS)
class PosixLocationTest {
    private static final String ROOT = "0";
    private static final String ANOTHER_ACCOUNT = "1"; // daemon, on Linux and macOS
    private static final String WRITABLE = "library location is writable by other users";

    private Path scratch;
    private Path parent;
    private Path dir;
    private Path library;
    private Path bridge;

    @BeforeEach
    void copyLibraries() throws Exception {
        // Next to the native build: unlike the temporary directory, its parents are protected.
        scratch = Files.createDirectory(
                TestNatives.dir().resolveSibling(".pyloros-location-" + UUID.randomUUID()));
        parent = Files.createDirectory(scratch.resolve("parent"));
        dir = Files.createDirectory(parent.resolve("lib"));
        library = Files.copy(TestNatives.library(), dir.resolve(TestNatives.library().getFileName()));
        bridge = Files.copy(TestNatives.bridge(), dir.resolve(TestNatives.bridge().getFileName()));
        // Everybody may read, so a refusal cannot come from a missing right.
        for (Path path : List.of(scratch, parent, dir, library, bridge)) {
            setMode(path, "rwxr-xr-x");
        }
    }

    @AfterEach
    void removeCopy() throws Exception {
        try (var walk = Files.walk(scratch)) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"library", "bridge", "dir", "parent"})
    // Only root can give a file away. In CI sudo needs no password.
    @EnabledIfEnvironmentVariable(named = "GITHUB_ACTIONS", matches = "true")
    void refusesWhatBelongsToAnotherAccount(String object) throws Exception {
        Path target = switch (object) {
            case "library" -> library;
            case "bridge" -> bridge;
            case "dir" -> dir;
            case "parent" -> parent;
            default -> throw new IllegalArgumentException(object);
        };
        String currentAccount = Files.getAttribute(scratch, "unix:uid").toString();
        try {
            give(target, ROOT);
            assertEquals("probe ok", probe("expect-allow", dir));
            give(target, ANOTHER_ACCOUNT);
            assertEquals("probe ok", probe("expect-refuse", dir, "library location has an untrusted owner"));
        } finally {
            give(target, currentAccount);
        }
    }

    @Test
    void followsALinkAboveTheLibrariesOnlyOnMacOs() throws Exception {
        Path behindLink = Files.createSymbolicLink(scratch.resolve("link"), parent).resolve("lib");
        if (OS.MAC.isCurrentOs()) {
            assertEquals("probe ok", probe("expect-allow", behindLink));
        } else {
            // Linux reports every link as writable by everybody.
            assertEquals("probe ok", probe("expect-refuse", behindLink, WRITABLE));
        }
        setMode(parent, "rwxrwxrwx");
        assertEquals("probe ok", probe("expect-refuse", behindLink, WRITABLE));
    }

    @Test
    void refusesAWritableDirectoryHigherUp() throws Exception {
        setMode(scratch, "rwxrwxrwx");
        assertEquals("probe ok", probe("expect-refuse", dir, WRITABLE));
    }

    @Test
    void refusesALinkThatOthersCanReplace() throws Exception {
        Path open = Files.createDirectory(scratch.resolve("open"));
        Path behindLink = Files.createSymbolicLink(open.resolve("link"), parent).resolve("lib");
        setMode(open, "rwxrwxrwx");
        // Everything behind the link is safe, but not the directory that holds it.
        assertEquals("probe ok", probe("expect-refuse", behindLink, WRITABLE));
    }

    @Test
    void refusesALinkInPlaceOfTheDirectory() throws Exception {
        Path link = Files.createSymbolicLink(scratch.resolve("link"), dir);
        assertEquals("probe ok", probe("expect-refuse", link, "library directory is not a directory"));
    }

    @Test
    @EnabledOnOs(OS.MAC) // Linux refuses the link
    void loadsTheFilesThatItChecked() throws Exception {
        Path behindLink = Files.createSymbolicLink(scratch.resolve("link"), parent).resolve("lib");
        List<String> loaded = new ArrayList<>();
        var ops = (NativeLibraries.Ops) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {NativeLibraries.Ops.class}, (proxy, method, args) -> {
                    if (method.getName().equals("isWindows")) {
                        return false;
                    }
                    assertEquals("loadLibrary", method.getName());
                    loaded.add((String) args[0]);
                    if (loaded.size() == 2) {
                        throw new IllegalStateException("both files are known, nothing was loaded");
                    }
                    return null;
                });
        var loader = new NativeLibraries.Loader(ops);
        assertThrows(IllegalStateException.class, () -> load(loader, behindLink));
        assertEquals(List.of(library.toRealPath().toString(), bridge.toRealPath().toString()), loaded);
    }

    @Test
    void acceptsOnlyAbsoluteAndNormalizedPaths() throws Exception {
        for (Path directory : List.of(Path.of(""), dir.resolve("..").resolve(dir.getFileName()))) {
            refusesForm(directory.resolve(library.getFileName()), bridge);
            refusesForm(library, directory.resolve(bridge.getFileName()));
        }
    }

    // Only one of the paths is wrong. The next check would refuse them as well, but for another reason.
    private static void refusesForm(Path libraryPath, Path bridgePath) throws Exception {
        String digest = TestNatives.sha256(TestNatives.library());
        var loader = new NativeLibraries.Loader(NativeLibraries.DEFAULT_OPS);
        var refusal = assertThrows(IllegalArgumentException.class,
                () -> loader.load(libraryPath, digest, bridgePath, digest));
        assertEquals("library paths must be absolute and normalized", refusal.getMessage());
    }

    private void load(NativeLibraries.Loader loader, Path directory) throws Exception {
        loader.load(directory.resolve(library.getFileName()), TestNatives.sha256(library),
                directory.resolve(bridge.getFileName()), TestNatives.sha256(bridge));
    }

    private static void setMode(Path path, String mode) throws Exception {
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(mode));
    }

    private static void give(Path path, String userId) throws Exception {
        Process chown = new ProcessBuilder("/usr/bin/sudo", "-n", "chown", userId, path.toString())
                .redirectErrorStream(true).start();
        String output = new String(chown.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, chown.waitFor(), output);
    }

    private String probe(String mode, Path directory, String... reason) throws Exception {
        String[] args = new String[4 + reason.length];
        args[0] = directory.resolve(library.getFileName()).toString();
        args[1] = TestNatives.sha256(TestNatives.library());
        args[2] = directory.resolve(bridge.getFileName()).toString();
        args[3] = TestNatives.sha256(TestNatives.bridge());
        System.arraycopy(reason, 0, args, 4, reason.length);
        return FreshJvmTest.run(mode, null, args);
    }
}
