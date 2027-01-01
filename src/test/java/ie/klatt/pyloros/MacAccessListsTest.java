package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MacAccessListsTest {
    private static final String MAC = "Mac OS X";
    private static final String ID = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000046";

    /** Runs {@code chmod}; the last argument is the file. */
    static void chmod(Object... arguments) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of("/bin/chmod"));
        for (Object argument : arguments) {
            command.add(argument.toString());
        }
        assertEquals(0, new ProcessBuilder(command).inheritIO().start().waitFor());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "drwxr-xr-x+   3 501  0     96 Dec 24 11:07 /opt/pyloros",
        " 0: " + ID + " deny delete",
        " 0: " + ID + " inherited deny write,append",
        " 1: " + ID + " allow read,execute,readattr,readextattr,readsecurity",
        " 12: " + ID + " inherited allow list,search,file_inherit,directory_inherit",
    })
    void acceptsEntriesThatAllowNoChange(String line) {
        assertFalse(MacAccessLists.allowsChanges(line));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writeattr",
        "writeextattr", "writesecurity", "chown", "a_future_right", "read,write", "write,read",
    })
    void refusesEveryRightToChange(String rights) {
        assertTrue(MacAccessLists.allowsChanges(" 0: " + ID + " allow " + rights));
        assertTrue(MacAccessLists.allowsChanges(" 10: " + ID + " inherited allow " + rights));
    }

    @ParameterizedTest
    @ValueSource(strings = {" 0: ", " 0: " + ID, " 0: " + ID + " audit read", " 0: user:two words deny delete"})
    void refusesAnEntryOfUnknownForm(String line) {
        assertTrue(MacAccessLists.allowsChanges(line));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void readsTheOutputOfTheCommand() {
        List<Path> path = List.of(Path.of("/x"));
        assertDoesNotThrow(() -> MacAccessLists.check(path, MAC,
                List.of("/bin/sh", "-c", "echo ' 0: " + ID + " deny delete'"), 30_000));
        assertThrows(SecurityException.class, () -> MacAccessLists.check(path, MAC,
                List.of("/bin/sh", "-c", "echo ' 0: " + ID + " allow delete'"), 30_000));
        assertThrows(SecurityException.class, () -> MacAccessLists.check(path, MAC,
                List.of("/bin/sh", "-c", "exit 1"), 30_000));
        assertThrows(SecurityException.class, () -> MacAccessLists.check(path, MAC,
                List.of("/bin/sh", "-c", "exec sleep 60"), 100));
    }

    @Test
    void asksOnlyOnMacOs() {
        List<Path> path = List.of(Path.of("/x"));
        List<String> missing = List.of("/nonexistent/ls");
        assertDoesNotThrow(() -> MacAccessLists.check(path, "Linux", missing, 30_000));
        assertThrows(IOException.class, () -> MacAccessLists.check(path, MAC, missing, 30_000));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void worksInAnInterruptedThread() {
        Thread.currentThread().interrupt();
        try {
            assertDoesNotThrow(() -> MacAccessLists.check(
                    List.of(Path.of("/")), MAC, List.of("/bin/ls", "-d"), 30_000));
        } finally {
            assertTrue(Thread.interrupted(), "the interrupt must stay visible to the caller");
        }
    }

    @Test
    @EnabledOnOs(OS.MAC)
    void readsRealAccessLists(@TempDir Path directory) throws Exception {
        Path file = Files.createFile(directory.resolve("a file"));
        chmod("+a", "everyone deny delete", directory);
        chmod("+a", "everyone allow read,execute", file);
        MacAccessLists.check(List.of(directory, file));

        // With an extended attribute, ls shows "@" after the mode and no longer "+".
        Path marked = Files.createFile(directory.resolve("marked"));
        Files.getFileAttributeView(marked, UserDefinedFileAttributeView.class)
                .write("test", ByteBuffer.wrap(new byte[] {1}));
        MacAccessLists.check(List.of(marked));
        chmod("+a", "everyone allow write", marked);
        assertThrows(SecurityException.class, () -> MacAccessLists.check(List.of(marked)));

        chmod("+a", "everyone allow add_file,file_inherit", directory);
        assertThrows(SecurityException.class, () -> MacAccessLists.check(List.of(directory)));
        Path heir = Files.createFile(directory.resolve("heir"));
        assertThrows(SecurityException.class, () -> MacAccessLists.check(List.of(heir)));

        // Nobody can hide an entry by forbidding everybody to read the list.
        chmod("-N", directory);
        chmod("+a", "everyone deny readsecurity", file);
        try {
            assertThrows(SecurityException.class, () -> MacAccessLists.check(List.of(file)));
        } finally {
            chmod("-N", file);
        }
        assertThrows(SecurityException.class,
                () -> MacAccessLists.check(List.of(directory.resolve("missing"))));
    }
}
