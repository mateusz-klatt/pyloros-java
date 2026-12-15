package ie.klatt.pyloros;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Loads libpyloros and the JNI bridge from one protected directory, after
 * checking each file's SHA-256. libpyloros is loaded first by full path, then
 * the bridge, which finds it through its own rpath ($ORIGIN, @loader_path) or,
 * on Windows, as the module already loaded. The bridge checks the ABI in
 * JNI_OnLoad; a mismatch makes loading fail before any other call.
 */
public final class NativeLibraries {
    private static Path loadedLibrary;
    private static Path loadedBridge;
    private static byte[] loadedLibraryDigest;
    private static byte[] loadedBridgeDigest;

    private NativeLibraries() {}

    /**
     * @param library       absolute path of libpyloros.so, libpyloros.dylib or pyloros.dll
     * @param librarySha256 expected SHA-256 of that file, hex
     * @param bridge        absolute path of the JNI bridge in the same directory
     * @param bridgeSha256  expected SHA-256 of the bridge, hex
     */
    public static synchronized void load(Path library, String librarySha256, Path bridge,
                                         String bridgeSha256) {
        Objects.requireNonNull(library, "library");
        Objects.requireNonNull(bridge, "bridge");
        byte[] libDigest = parseDigest(librarySha256);
        byte[] bridgeDigest = parseDigest(bridgeSha256);
        if (loadedLibrary != null) {
            // A repeated call must name the same files and the same verified digests.
            if (loadedLibrary.equals(library) && loadedBridge.equals(bridge)
                    && MessageDigest.isEqual(loadedLibraryDigest, libDigest)
                    && MessageDigest.isEqual(loadedBridgeDigest, bridgeDigest)) {
                return;
            }
            throw new IllegalStateException("a different Pyloros library is already loaded");
        }
        if (!library.isAbsolute() || !bridge.isAbsolute()
                || !library.normalize().equals(library) || !bridge.normalize().equals(bridge)) {
            throw new IllegalArgumentException("library paths must be absolute and normalized");
        }
        if (!Objects.equals(library.getParent(), bridge.getParent())) {
            throw new IllegalArgumentException("library and bridge must share one directory");
        }
        checkDirectory(library.getParent());
        verify(library, libDigest);
        verify(bridge, bridgeDigest);
        System.load(library.toString());
        System.load(bridge.toString());
        int v = NativeApi.abiVersion();
        if ((v >>> 16) != (Abi.VERSION_1_0 >>> 16) || (v & 0xffff) < (Abi.VERSION_1_0 & 0xffff)) {
            throw new UnsatisfiedLinkError("unsupported Pyloros ABI");
        }
        loadedLibrary = library;
        loadedBridge = bridge;
        loadedLibraryDigest = libDigest;
        loadedBridgeDigest = bridgeDigest;
    }

    static synchronized void requireLoaded() {
        if (loadedLibrary == null) {
            throw new IllegalStateException("call NativeLibraries.load first");
        }
    }

    private static void checkDirectory(Path dir) {
        try {
            BasicFileAttributes a = Files.readAttributes(dir, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!a.isDirectory()) {
                throw new SecurityException("library directory is not a directory");
            }
            // The directory and every parent must be safe from other users.
            for (Path p = dir; p != null; p = p.getParent()) {
                checkNotWritableByOthers(p);
            }
        } catch (IOException e) {
            throw new SecurityException("library directory is not readable");
        }
    }

    private static void checkNotWritableByOthers(Path p) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(p, PosixFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            return; // Windows: protect the directory with ACLs; the digest still applies
        }
        PosixFileAttributes a = view.readAttributes();
        String owner = a.owner().getName();
        if (!owner.equals("root") && !owner.equals(System.getProperty("user.name"))) {
            throw new SecurityException("library location has an untrusted owner");
        }
        Set<PosixFilePermission> perms = a.permissions();
        if (perms.contains(PosixFilePermission.GROUP_WRITE)
                || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
            throw new SecurityException("library location is writable by other users");
        }
    }

    private static byte[] parseDigest(String expectedHex) {
        Objects.requireNonNull(expectedHex, "expected SHA-256");
        byte[] expected;
        try {
            expected = HexFormat.of().parseHex(expectedHex.toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("expected SHA-256 is not hex");
        }
        if (expected.length != 32) {
            throw new IllegalArgumentException("expected SHA-256 must be 32 bytes");
        }
        return expected;
    }

    private static void verify(Path file, byte[] expected) {
        try {
            BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile()) {
                throw new SecurityException("library is not a regular file");
            }
            checkNotWritableByOthers(file);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                byte[] buf = new byte[65536];
                for (int n; (n = in.read(buf)) > 0; ) {
                    md.update(buf, 0, n);
                }
            }
            if (!MessageDigest.isEqual(md.digest(), expected)) {
                throw new SecurityException("library digest mismatch");
            }
        } catch (IOException e) {
            throw new SecurityException("library is not readable");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
