package ie.klatt.pyloros;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Paths of the test double and bridge built by {@code native/CMakeLists.txt}.
 *
 * <p>On Windows, {@code NativeLibraries.load} verifies the raw DACL of both DLLs
 * and every ancestor directory up to the drive root. Build directories under
 * {@code %TEMP%} or shared CI workspaces can carry inherited Modify ACEs for
 * sandbox or service SIDs; {@link #dir()} therefore stages the DLLs once per JVM
 * into a protected-DACL directory (inheritance disabled, granting access by SID
 * only to the current user, {@code SYSTEM}, and {@code Administrators}) under a
 * clean parent chain ({@code -Dpyloros.test.winStageBase}, defaulting to
 * {@code user.home}). The chosen base directory's ancestor chain to the volume
 * root must itself be free of untrusted write/delete/DAC ACEs.
 */
final class TestNatives {
    private static final String WIN_STAGE_PREFIX = ".pyloros-java-test-";
    private static final Pattern STAGE_NAME =
            Pattern.compile(Pattern.quote(WIN_STAGE_PREFIX) + "([0-9]{1,18})-.+");
    private static final Pattern SID_PATTERN = Pattern.compile("S-1-[0-9]+(?:-[0-9]+)+");

    private static Path stagedSource;
    private static Path stagedDir;
    private static String cachedUserSid;

    private TestNatives() {}

    static Path dir() {
        String d = System.getProperty("pyloros.test.nativeDir");
        if (d == null || d.isEmpty()) {
            throw new IllegalStateException("set -Dpyloros.test.nativeDir");
        }
        Path raw = Path.of(d).toAbsolutePath().normalize();
        if (!windows()) {
            return raw;
        }
        return stageWindowsDir(raw);
    }

    static boolean windows() {
        return NativeLibraries.isWindowsOsName(System.getProperty("os.name", ""));
    }

    private static boolean mac() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
    }

    static Path library() {
        if (windows()) {
            return dir().resolve("pyloros.dll");
        }
        return dir().resolve(mac() ? "libpyloros.dylib" : "libpyloros.so");
    }

    static Path bridge() {
        if (windows()) {
            return dir().resolve("pyloros_jni.dll");
        }
        return dir().resolve(mac() ? "libpyloros_jni.dylib" : "libpyloros_jni.so");
    }

    static String sha256(Path p) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));
    }

    /** Idempotent: repeated loads with the same digests are allowed. */
    static void load() throws Exception {
        NativeLibraries.load(library(), sha256(library()), bridge(), sha256(bridge()));
    }

    private static synchronized Path stageWindowsDir(Path raw) {
        Path fileName = raw.getFileName();
        if (fileName != null && fileName.toString().startsWith(WIN_STAGE_PREFIX)) {
            return raw;
        }
        if (stagedDir != null && raw.equals(stagedSource)) {
            return stagedDir;
        }
        String customBase = System.getProperty("pyloros.test.winStageBase");
        Path base = Path.of(customBase != null && !customBase.isEmpty()
                ? customBase
                : System.getProperty("user.home")).toAbsolutePath().normalize();
        cleanStaleStageDirs(base);
        try {
            Path stage = Files.createDirectory(base.resolve(
                    WIN_STAGE_PREFIX + ProcessHandle.current().pid() + "-" + UUID.randomUUID()));
            restrictWindowsDirectory(stage);
            for (String dll : List.of("pyloros.dll", "pyloros_jni.dll")) {
                Path src = raw.resolve(dll);
                if (Files.isRegularFile(src)) {
                    Files.copy(src, stage.resolve(dll), StandardCopyOption.REPLACE_EXISTING);
                }
            }
            stagedSource = raw;
            stagedDir = stage;
            return stage;
        } catch (IOException e) {
            throw new IllegalStateException("failed to stage Windows test DLLs under " + base, e);
        }
    }

    private static void cleanStaleStageDirs(Path base) {
        if (!Files.isDirectory(base)) {
            return;
        }
        try (var entries = Files.list(base)) {
            entries.filter(TestNatives::isStaleStageDir).forEach(TestNatives::deleteTreeQuietly);
        } catch (IOException ignored) {
            // Best-effort sweep of unlocked directories from previous exited test runs.
        }
    }

    /** The name contains the process ID. A running process may be between creating and loading the DLLs. */
    static boolean isStaleStageDir(Path dir) {
        Matcher name = STAGE_NAME.matcher(String.valueOf(dir.getFileName()));
        return name.matches()
                && ProcessHandle.of(Long.parseLong(name.group(1))).filter(ProcessHandle::isAlive).isEmpty();
    }

    private static void deleteTreeQuietly(Path root) {
        try (var walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        } catch (IOException ignored) {
            // Still held by a concurrent test process; leave untouched.
        }
    }

    /**
     * Applies a protected DACL (inheritance removed) granting FullControl by SID
     * only to the current user, SYSTEM (S-1-5-18), and Administrators (S-1-5-32-544).
     */
    static void restrictWindowsDirectory(Path dir) throws IOException {
        String sid = currentWindowsUserSid();
        runSystemTool("icacls.exe", dir.toString(), "/inheritance:r", "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*" + sid + ":(OI)(CI)F");
    }

    static void grantWindowsDirectory(Path dir, String grantSpec) throws IOException {
        runSystemTool("icacls.exe", dir.toString(), "/grant", grantSpec);
    }

    static void createWindowsJunction(Path link, Path target) throws IOException {
        runSystemTool("cmd.exe", "/c", "mklink", "/J", link.toString(), target.toString());
    }

    /**
     * Applies a protected DACL (inheritance removed) granting FullControl by SID
     * only to the current user and SYSTEM (S-1-5-18), matching private-key rules.
     */
    static void restrictWindowsKeyFile(Path file) throws IOException {
        String sid = currentWindowsUserSid();
        runSystemTool("icacls.exe", file.toString(), "/inheritance:r", "/grant:r",
                "*S-1-5-18:F",
                "*" + sid + ":F");
    }

    private static synchronized String currentWindowsUserSid() throws IOException {
        if (cachedUserSid != null) {
            return cachedUserSid;
        }
        String out = runSystemTool("whoami.exe", "/user", "/fo", "csv", "/nh");
        Matcher m = SID_PATTERN.matcher(out);
        if (!m.find()) {
            throw new IOException("could not parse current user SID from whoami output: " + out);
        }
        cachedUserSid = m.group();
        return cachedUserSid;
    }

    private static String runSystemTool(String exeName, String... args) throws IOException {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isEmpty()) {
            sysRoot = "C:\\Windows";
        }
        Path exe = Path.of(sysRoot, "System32", exeName);
        String[] cmd = new String[args.length + 1];
        cmd[0] = exe.toString();
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        byte[] outputBytes = p.getInputStream().readAllBytes();
        try {
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                throw new IOException(exeName + " timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(exeName + " interrupted", e);
        }
        String output = new String(outputBytes, StandardCharsets.UTF_8).trim();
        if (p.exitValue() != 0) {
            throw new IOException(exeName + " failed (exit " + p.exitValue() + "): " + output);
        }
        return output;
    }
}
