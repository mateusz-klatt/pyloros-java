package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Owner and DACL rules of the Windows loader, checked against real NTFS objects.
 *
 * <p>Every test first loads the libraries from its private directory, then changes one
 * thing. A refusal can therefore come only from that change.
 */
@Tag("mock") // the probe opens a config path that only the test double accepts
@EnabledOnOs(OS.WINDOWS)
class WindowsAclTest {
    private static final String EVERYONE = "*S-1-1-0";

    private Path scratch;
    private Path parent;
    private Path dir;
    private Path library;
    private Path bridge;

    @BeforeEach
    void createTrustedCopy() throws Exception {
        scratch = Files.createDirectory(
                TestNatives.dir().getParent().resolve(".pyloros-win-acl-" + UUID.randomUUID()));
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

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({
        "library, WD", "library, AD", "library, DE", "library, WDAC", "library, WO", "library, GA",
        "bridge, WD", "bridge, AD", "bridge, DE", "bridge, WDAC", "bridge, WO", "bridge, GA",
        "dir, WD", "dir, DC", "dir, DE", "dir, WDAC", "dir, WO", "dir, GA",
        "parent, DC", "parent, DE", "parent, WDAC", "parent, WO", "parent, GA",
    })
    void refusesOneForbiddenRightForAnotherAccount(String object, String right) throws Exception {
        grant(object, "(" + right + ")");
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({
        "library, (RX)", "bridge, (RX)", "dir, (RX)", "parent, (RX)",
        // Another account may add entries next to the library directory, not inside it.
        "parent, (WD)", "parent, (AD)",
        // An inherit-only entry does not apply to the directory itself.
        "dir, (OI)(CI)(IO)(F)",
    })
    void allowsRightsThatCannotReplaceTheLibraries(String object, String rights) throws Exception {
        grant(object, rights);
        assertEquals("probe ok", probe("win-expect-allow"));
    }

    @ParameterizedTest
    @CsvSource({"library", "bridge", "dir", "parent"})
    void refusesAnUntrustedOwner(String object) throws Exception {
        // Needs an elevated account, as on the CI runner.
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                path(object).toString(), "/setowner", EVERYONE);
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    @Test
    void refusesANullDacl() throws Exception {
        String script = "$ErrorActionPreference = 'Stop';"
                + "$t = Add-Type -PassThru -Namespace PylorosTest -Name Acl -MemberDefinition '"
                + "[DllImport(\"advapi32.dll\", CharSet = CharSet.Unicode)] public static extern uint "
                + "SetNamedSecurityInfoW(string name, int type, uint info, IntPtr owner, IntPtr group, "
                + "IntPtr dacl, IntPtr sacl);';"
                // SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, no DACL.
                + "$rc = $t::SetNamedSecurityInfoW($env:PYLOROS_ACL_TARGET, 1, 4, 0, 0, 0, 0);"
                + "if ($rc -ne 0) { throw \"SetNamedSecurityInfoW failed: $rc\" }";
        ProcessBuilder command = new ProcessBuilder(
                FreshJvmTest.system32("WindowsPowerShell\\v1.0\\powershell.exe"), "-NoProfile",
                "-NonInteractive", "-EncodedCommand", Base64.getEncoder().encodeToString(
                        script.getBytes(StandardCharsets.UTF_16LE)));
        command.environment().put("PYLOROS_ACL_TARGET", library.toString());
        FreshJvmTest.WinToolResult result = FreshJvmTest.execWinTool(true, command);
        assertEquals(0, result.exitCode(), result.output());
        String listing = FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                library.toString()).output();
        assertTrue(listing.contains("No permissions are set"), listing);
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    private void grant(String object, String rights) throws Exception {
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                path(object).toString(), "/grant", EVERYONE + ":" + rights);
    }

    private Path path(String object) {
        return switch (object) {
            case "library" -> library;
            case "bridge" -> bridge;
            case "dir" -> dir;
            case "parent" -> parent;
            default -> throw new IllegalArgumentException(object);
        };
    }

    private String probe(String mode) throws Exception {
        return FreshJvmTest.run(mode, null, library.toString(), TestNatives.sha256(TestNatives.library()),
                bridge.toString(), TestNatives.sha256(TestNatives.bridge()));
    }
}
