package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

/**
 * A private copy of both Windows libraries, checked to load before each test changes one thing.
 * A refusal can therefore come only from that change.
 */
abstract class WindowsLibraryCopy {
    static final String EVERYONE = "*S-1-1-0";

    Path scratch;
    Path parent;
    Path dir;
    Path library;
    Path bridge;

    @BeforeEach
    void createTrustedCopy() throws Exception {
        scratch = Files.createDirectory(
                TestNatives.dir().getParent().resolve(".pyloros-win-copy-" + UUID.randomUUID()));
        TestNatives.restrictWindowsDirectory(scratch);
        parent = Files.createDirectory(scratch.resolve("parent"));
        TestNatives.restrictWindowsDirectory(parent);
        dir = Files.createDirectory(parent.resolve("lib"));
        TestNatives.restrictWindowsDirectory(dir);
        library = Files.copy(TestNatives.library(), dir.resolve("pyloros.dll"));
        bridge = Files.copy(TestNatives.bridge(), dir.resolve("pyloros_jni.dll"));
        // Protected file DACLs: a change on a directory must not reach the files.
        TestNatives.restrictWindowsKeyFile(library);
        TestNatives.restrictWindowsKeyFile(bridge);
        assertEquals("probe ok", probe("win-expect-allow"));
    }

    @AfterEach
    void removeCopy() {
        if (scratch != null) {
            FreshJvmTest.deleteWindowsScratch(scratch);
        }
    }

    Path path(String object) {
        return switch (object) {
            case "library" -> library;
            case "bridge" -> bridge;
            case "dir" -> dir;
            case "parent" -> parent;
            default -> throw new IllegalArgumentException(object);
        };
    }

    String probe(String mode, String... more) throws Exception {
        return probe(mode, dir, more);
    }

    static String probe(String mode, Path directory, String... more) throws Exception {
        String[] args = new String[4 + more.length];
        args[0] = directory.resolve("pyloros.dll").toString();
        args[1] = TestNatives.sha256(TestNatives.library());
        args[2] = directory.resolve("pyloros_jni.dll").toString();
        args[3] = TestNatives.sha256(TestNatives.bridge());
        System.arraycopy(more, 0, args, 4, more.length);
        return FreshJvmTest.run(mode, null, args);
    }
}
