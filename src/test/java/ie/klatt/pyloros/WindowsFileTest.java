package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What other programs, links and libraries can and cannot do to the Windows loader. */
@Tag("mock") // the probe opens a config path that only the test double accepts
@EnabledOnOs(OS.WINDOWS)
class WindowsFileTest extends WindowsLibraryCopy {
    @Test
    void loadedLibrariesCannotBeWrittenRenamedOrDeleted() throws Exception {
        assertEquals("probe ok", probe("win-held-files", anotherLibrary("held").toString()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"library", "bridge"})
    void refusesAFileThatIsMappedForWriting(String object) throws Exception {
        assertEquals("probe ok", probe("win-mapped-file", path(object).toString()));
    }

    @Test
    void usesItsOwnLibraryWhenAnotherOneHasTheSameName() throws Exception {
        assertEquals("probe ok", probe("win-lookalike", anotherLibrary("lookalike").toString()));
    }

    @Test
    void refusesALinkToANetworkShare() throws Exception {
        String local = dir.toString();
        Path share = Path.of("\\\\localhost\\" + local.charAt(0) + "$" + local.substring(2));
        Path link = Files.createSymbolicLink(scratch.resolve("share"), share);
        try {
            // The files are readable through the link, so only its target can be the reason.
            assertEquals(TestNatives.sha256(library), TestNatives.sha256(link.resolve("pyloros.dll")));
            assertEquals("probe ok", probe("win-expect-refuse", link, "UNC and device paths are refused"));
        } finally {
            Files.delete(link);
        }
    }

    @Test
    void loadsFromProgramFiles() throws Exception {
        // Needs an elevated account, as on the CI runner. The permissions are the inherited ones.
        Path installed = Files.createDirectory(
                Path.of(System.getenv("ProgramFiles"), "pyloros-java-test-" + UUID.randomUUID()));
        try {
            Files.copy(library, installed.resolve("pyloros.dll"));
            Files.copy(bridge, installed.resolve("pyloros_jni.dll"));
            assertEquals("probe ok", probe("win-expect-allow", installed));
        } finally {
            FreshJvmTest.deleteWindowsScratch(installed);
        }
    }

    /** A Windows library without any Pyloros function, stored as {@code pyloros.dll} in its own directory. */
    private Path anotherLibrary(String name) throws Exception {
        Path directory = Files.createDirectory(scratch.resolve(name));
        return Files.copy(Path.of(FreshJvmTest.system32("version.dll")), directory.resolve("pyloros.dll"));
    }
}
