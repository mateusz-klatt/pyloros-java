package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs after packaging (Failsafe). The built jar must contain the project's
 * full Apache-2.0 text as META-INF/LICENSE and its NOTICE as META-INF/NOTICE,
 * byte for byte. The negative cases prove the check rejects a broken jar.
 */
class JarLicenseIT {
    private static Path prop(String name) {
        String v = System.getProperty(name);
        if (v == null || v.isEmpty()) {
            throw new IllegalStateException("missing -D" + name);
        }
        return Path.of(v);
    }

    /** Throws AssertionError unless the jar carries exactly these LICENSE and NOTICE files. */
    static void check(Path jar, byte[] license, byte[] notice) throws IOException {
        String text = new String(license, StandardCharsets.UTF_8);
        if (!text.contains("Apache License") || !text.contains("Version 2.0")
                || !text.contains("END OF TERMS AND CONDITIONS")) {
            throw new AssertionError("project LICENSE is not the full Apache-2.0 text");
        }
        try (JarFile jf = new JarFile(jar.toFile())) {
            var entries = jf.entries();
            while (entries.hasMoreElements()) {
                String entryName = entries.nextElement().getName();
                if (entryName.startsWith("ie/klatt/pyloros/example/")
                        || entryName.contains("Demo")
                        || entryName.contains("Simulation")) {
                    throw new AssertionError("example/simulation entry leaked into SDK jar: " + entryName);
                }
            }
            for (Map.Entry<String, byte[]> want : Map.of(
                    "META-INF/LICENSE", license, "META-INF/NOTICE", notice).entrySet()) {
                ZipEntry e = jf.getEntry(want.getKey());
                if (e == null) {
                    throw new AssertionError(want.getKey() + " missing from " + jar.getFileName());
                }
                try (InputStream in = jf.getInputStream(e)) {
                    if (!Arrays.equals(in.readAllBytes(), want.getValue())) {
                        throw new AssertionError(want.getKey() + " differs from the project file");
                    }
                }
            }
        }
    }

    private static byte[] license() throws IOException {
        return Files.readAllBytes(prop("pyloros.test.license"));
    }

    private static byte[] notice() throws IOException {
        return Files.readAllBytes(prop("pyloros.test.notice"));
    }

    private static Path jarWith(Path dir, String name, Map<String, byte[]> entries) throws IOException {
        Path jar = dir.resolve(name);
        try (OutputStream os = Files.newOutputStream(jar); ZipOutputStream z = new ZipOutputStream(os)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                z.putNextEntry(new ZipEntry(e.getKey()));
                z.write(e.getValue());
                z.closeEntry();
            }
        }
        return jar;
    }

    @Test
    void builtJarCarriesLicenseAndNotice() throws IOException {
        Path jar = prop("pyloros.test.jar");
        assertTrue(Files.isRegularFile(jar), "jar exists: " + jar);
        assertDoesNotThrow(() -> check(jar, license(), notice()));
    }

    @Test
    void rejectsAJarWithoutLicense(@TempDir Path dir) throws IOException {
        Path jar = jarWith(dir, "no-license.jar", Map.of("META-INF/NOTICE", notice()));
        assertThrows(AssertionError.class, () -> check(jar, license(), notice()));
    }

    @Test
    void rejectsATruncatedLicense(@TempDir Path dir) throws IOException {
        byte[] full = license();
        byte[] cut = Arrays.copyOf(full, full.length / 2);
        Path jar = jarWith(dir, "short-license.jar",
                Map.of("META-INF/LICENSE", cut, "META-INF/NOTICE", notice()));
        assertThrows(AssertionError.class, () -> check(jar, license(), notice()));
    }

    @Test
    void rejectsAJarWithoutNotice(@TempDir Path dir) throws IOException {
        Path jar = jarWith(dir, "no-notice.jar", Map.of("META-INF/LICENSE", license()));
        assertThrows(AssertionError.class, () -> check(jar, license(), notice()));
    }

    @Test
    void rejectsAProjectLicenseThatIsNotApache(@TempDir Path dir) throws IOException {
        byte[] other = "MIT License\n".getBytes(StandardCharsets.UTF_8);
        Path jar = jarWith(dir, "other.jar", Map.of("META-INF/LICENSE", other, "META-INF/NOTICE", notice()));
        assertThrows(AssertionError.class, () -> check(jar, other, notice()));
    }

    @Test
    void rejectsAJarContainingExampleOrSimulationClasses(@TempDir Path dir) throws IOException {
        Path jar = jarWith(dir, "leaked-demo.jar", Map.of(
                "META-INF/LICENSE", license(),
                "META-INF/NOTICE", notice(),
                "ie/klatt/pyloros/example/PylorosConsoleDemo.class", new byte[] {0x01}));
        assertThrows(AssertionError.class, () -> check(jar, license(), notice()));
    }
}
