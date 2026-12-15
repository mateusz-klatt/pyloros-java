package ie.klatt.pyloros;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;

/** Paths of the test double and bridge built by native/CMakeLists.txt. */
final class TestNatives {
    private TestNatives() {}

    static Path dir() {
        String d = System.getProperty("pyloros.test.nativeDir");
        if (d == null || d.isEmpty()) {
            throw new IllegalStateException("set -Dpyloros.test.nativeDir");
        }
        return Path.of(d).toAbsolutePath().normalize();
    }

    static boolean windows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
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
}
