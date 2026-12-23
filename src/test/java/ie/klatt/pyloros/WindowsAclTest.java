package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.util.Base64;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Owner and DACL rules of the Windows loader, checked against real NTFS objects.
 */
@Tag("mock") // the probe opens a config path that only the test double accepts
@EnabledOnOs(OS.WINDOWS)
class WindowsAclTest extends WindowsLibraryCopy {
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
        runPowerShell(script, library, "");
        String listing = FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                library.toString()).output();
        assertTrue(listing.contains("No permissions are set"), listing);
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    @ParameterizedTest
    @CsvSource({"library", "bridge", "dir", "parent"})
    void refusesAnEntryOfAnUnknownKind(String object) throws Exception {
        // A conditional entry. It only grants reading, but the loader cannot judge its condition.
        String entry = "(XA;;FR;;;WD;(@User.Title==\"PM\"))";
        String script = "$ErrorActionPreference = 'Stop';"
                + "$t = Add-Type -PassThru -Namespace PylorosTest -Name Sddl -MemberDefinition '"
                + "[DllImport(\"advapi32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] public static extern "
                + "bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text, uint revision, "
                + "out IntPtr descriptor, IntPtr size);"
                + "[DllImport(\"advapi32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] public static extern "
                + "bool SetFileSecurityW(string name, uint info, IntPtr descriptor);"
                + "';"
                + "$p = $env:PYLOROS_ACL_TARGET;"
                + "$sddl = (Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('Access') + $env:PYLOROS_ACL_ENTRY;"
                + "$d = [IntPtr]::Zero;"
                + "if (-not $t::ConvertStringSecurityDescriptorToSecurityDescriptorW($sddl, 1, [ref]$d, 0)) "
                + "{ throw \"SDDL refused: $sddl\" }"
                // DACL_SECURITY_INFORMATION
                + "if (-not $t::SetFileSecurityW($p, 4, $d)) { throw 'SetFileSecurityW failed' }";
        runPowerShell(script, path(object), entry);
        Path saved = scratch.resolve("saved-acl");
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                path(object).toString(), "/save", saved.toString());
        String sddl = Files.readString(saved, StandardCharsets.UTF_16LE);
        assertTrue(sddl.contains("(XA;"), sddl);
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    @ParameterizedTest
    @CsvSource({"dir", "parent"})
    void refusesADirectoryWhosePermissionsCannotBeRead(String object) throws Exception {
        // OWNER RIGHTS: otherwise the owner may always read them.
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                path(object).toString(), "/deny", "*S-1-3-4:(RC)");
        assertThrows(AccessDeniedException.class,
                () -> Files.getFileAttributeView(path(object), AclFileAttributeView.class).getAcl());
        assertEquals("probe ok", probe("win-expect-refuse"));
    }

    private void grant(String object, String rights) throws Exception {
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                path(object).toString(), "/grant", EVERYONE + ":" + rights);
    }

    private static void runPowerShell(String script, Path target, String entry) throws Exception {
        ProcessBuilder command = new ProcessBuilder(
                FreshJvmTest.system32("WindowsPowerShell\\v1.0\\powershell.exe"), "-NoProfile",
                "-NonInteractive", "-EncodedCommand", Base64.getEncoder().encodeToString(
                        script.getBytes(StandardCharsets.UTF_16LE)));
        command.environment().put("PYLOROS_ACL_TARGET", target.toString());
        command.environment().put("PYLOROS_ACL_ENTRY", entry);
        FreshJvmTest.WinToolResult result = FreshJvmTest.execWinTool(true, command);
        assertEquals(0, result.exitCode(), result.output());
    }
}
