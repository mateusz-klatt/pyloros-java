package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An administrator installs the libraries under Program Files, and a normal user loads them. */
@Tag("mock") // the probe opens a config path that only the test double accepts
@EnabledOnOs(OS.WINDOWS)
// It creates a real account, so it runs only on a machine that GitHub deletes after the job.
@EnabledIfEnvironmentVariable(named = "RUNNER_ENVIRONMENT", matches = "github-hosted")
class WindowsNormalUserTest {
    private static final String ADMINISTRATORS = "*S-1-5-32-544";

    private static final String STRICT = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue';";

    private static final String CREATE_ACCOUNT = STRICT
            + "$password = ConvertTo-SecureString $env:PYLOROS_PASSWORD -AsPlainText -Force;"
            + "New-LocalUser -Name $env:PYLOROS_ACCOUNT -Password $password | Out-Null;"
            // Users. New-LocalUser adds the account to no group.
            + "Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $env:PYLOROS_ACCOUNT";

    private static final String DELETE_ACCOUNT = STRICT + "Remove-LocalUser -Name $env:PYLOROS_ACCOUNT";

    private static final String RUN_AS_ACCOUNT = STRICT
            + "$start = New-Object System.Diagnostics.ProcessStartInfo($env:PYLOROS_PROGRAM, $env:PYLOROS_ARGUMENTS);"
            + "$start.UserName = $env:PYLOROS_ACCOUNT;"
            + "$start.Domain = '.';"
            + "$start.Password = ConvertTo-SecureString $env:PYLOROS_PASSWORD -AsPlainText -Force;"
            + "$start.WorkingDirectory = $env:PYLOROS_DIRECTORY;"
            + "$start.UseShellExecute = $false;"
            + "$start.RedirectStandardOutput = $true;"
            + "$start.RedirectStandardError = $true;"
            + "$process = [System.Diagnostics.Process]::Start($start);"
            + "$output = $process.StandardOutput.ReadToEndAsync();"
            + "$errors = $process.StandardError.ReadToEndAsync();"
            + "if (-not $process.WaitForExit(60000)) { $process.Kill(); throw 'the probe did not end' }"
            + "[Console]::Out.Write($output.Result + $errors.Result);"
            + "exit $process.ExitCode";

    private static Map<String, String> account;

    private Path parent;
    private Path dir;

    @BeforeAll
    static void createAccount() throws Exception {
        account = Map.of(
                "PYLOROS_ACCOUNT", "pyloros-" + UUID.randomUUID().toString().substring(0, 8),
                // The prefix satisfies the password rules of Windows Server.
                "PYLOROS_PASSWORD", "Aa1!" + UUID.randomUUID());
        FreshJvmTest.runPowerShell(CREATE_ACCOUNT, account);
    }

    @AfterAll
    static void deleteAccount() throws Exception {
        FreshJvmTest.runPowerShell(DELETE_ACCOUNT, account);
    }

    @BeforeEach
    void installAsAdministrator() throws Exception {
        parent = Files.createDirectory(
                Path.of(System.getenv("ProgramFiles"), "pyloros-java-test-" + UUID.randomUUID()));
        dir = Files.createDirectory(parent.resolve("lib"));
        Files.copy(TestNatives.library(), dir.resolve("pyloros.dll"));
        Files.copy(TestNatives.bridge(), dir.resolve("pyloros_jni.dll"));
        // The account may not be able to read the build directory.
        copyClasses(NativeLibraries.class, "classes");
        copyClasses(FreshJvmProbe.class, "test-classes");
    }

    @AfterEach
    void uninstall() {
        if (parent != null) {
            FreshJvmTest.deleteWindowsScratch(parent);
        }
    }

    /** Every test names the owner, because the one that Windows chooses depends on the account. */
    private void giveTo(String owner) throws Exception {
        String icacls = FreshJvmTest.system32("icacls.exe");
        FreshJvmTest.execWinTool(true, icacls, parent.toString(), "/setowner", owner, "/T");
        // The permissions of Program Files again. They also give the owner full access.
        FreshJvmTest.execWinTool(true, icacls, parent.toString(), "/reset", "/T");
    }

    @Test
    void loadsWhatAnAdministratorInstalled() throws Exception {
        giveTo(ADMINISTRATORS);
        probeAsNormalUser("win-normal-user");
    }

    @Test
    void refusesFilesThatBelongToOneAdministrator() throws Exception {
        giveTo(System.getProperty("user.name"));
        probeAsNormalUser("expect-refuse", "(rc=-6)");
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "parent"})
    void refusesADirectoryWhosePermissionsItCannotRead(String object) throws Exception {
        giveTo(ADMINISTRATORS);
        probeAsNormalUser("expect-allow");
        // Only the right to read the permissions, and only for this directory itself.
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("icacls.exe"),
                (object.equals("dir") ? dir : parent).toString(),
                "/deny", account.get("PYLOROS_ACCOUNT") + ":(RC)");
        probeAsNormalUser("expect-refuse", "(rc=-4)");
    }

    private void copyClasses(Class<?> member, String name) throws Exception {
        Path source = Path.of(member.getProtectionDomain().getCodeSource().getLocation().toURI());
        FreshJvmTest.execWinTool(true, FreshJvmTest.system32("xcopy.exe"),
                source.toString(), parent.resolve(name).toString(), "/E", "/I", "/Q");
    }

    private void probeAsNormalUser(String mode, String... reason) throws Exception {
        List<String> arguments = new ArrayList<>(List.of(
                // Relative to the working directory: Windows allows 1024 characters in all.
                "-XX:-UsePerfData", "-cp", "classes" + File.pathSeparator + "test-classes",
                FreshJvmProbe.class.getName(), mode,
                dir.resolve("pyloros.dll").toString(), TestNatives.sha256(TestNatives.library()),
                dir.resolve("pyloros_jni.dll").toString(), TestNatives.sha256(TestNatives.bridge())));
        arguments.addAll(List.of(reason));
        Map<String, String> environment = new HashMap<>(account);
        environment.put("PYLOROS_PROGRAM", Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
        environment.put("PYLOROS_ARGUMENTS", arguments.stream()
                .map(argument -> '"' + argument + '"').collect(Collectors.joining(" ")));
        environment.put("PYLOROS_DIRECTORY", parent.toString());
        try {
            String output = FreshJvmTest.runPowerShell(RUN_AS_ACCOUNT, environment);
            assertTrue(output.contains("probe ok"), output);
        } catch (AssertionError e) {
            throw new AssertionError(e.getMessage() + System.lineSeparator() + permissions(), e);
        }
    }

    /** Owners and access lists from the library up to the drive, because they explain most failures. */
    private String permissions() throws Exception {
        return FreshJvmTest.runPowerShell(STRICT
                + "for ($p = $env:PYLOROS_LIBRARY; $p; $p = Split-Path -Parent $p) {"
                + " $p + ' ' + (Get-Acl -LiteralPath $p).Sddl }",
                Map.of("PYLOROS_LIBRARY", dir.resolve("pyloros.dll").toString()));
    }
}
