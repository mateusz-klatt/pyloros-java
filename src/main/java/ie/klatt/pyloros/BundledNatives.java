package ie.klatt.pyloros;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Properties;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Extracts libpyloros and the JNI bridge from the {@code natives-<platform>} JAR.
 *
 * <p>The expected digests come from {@code natives.properties} in the main JAR. The
 * files go to a subdirectory named after both digests, so versions never replace each
 * other and a file that is already there is left alone. {@link NativeLibraries#load}
 * checks the result like any other pair of files.
 */
record BundledNatives(Path library, String librarySha256, Path bridge, String bridgeSha256) {
    static final String DIGESTS = "natives.properties";

    /** Platform name used in classifiers and resource paths, for example {@code linux-x86_64}. */
    static String platform(String osName, String osArch) {
        String os = osName.toLowerCase(Locale.ROOT);
        String family;
        if (NativeLibraries.isWindowsOsName(osName)) {
            family = "windows";
        } else if (os.startsWith("mac")) {
            family = "macos";
        } else {
            family = os.replace(' ', '_');
        }
        String arch = osArch.toLowerCase(Locale.ROOT);
        return family + "-" + ("amd64".equals(arch) ? "x86_64" : arch);
    }

    /**
     * @param directory checked by the caller; absolute and safe from other users
     * @param resources opens a resource relative to this package, or returns null
     */
    static BundledNatives extract(Path directory, String platform, Function<String, InputStream> resources) {
        return extract(directory, platform, resources, target -> {});
    }

    /**
     * @param directory    checked by the caller; absolute and safe from other users
     * @param resources    opens a resource relative to this package, or returns null
     * @param verifyTarget verifies the versioned subdirectory before any file is written into it
     */
    static BundledNatives extract(Path directory, String platform, Function<String, InputStream> resources,
                                  Consumer<Path> verifyTarget) {
        Properties digests = new Properties();
        try (InputStream in = resources.apply(DIGESTS)) {
            if (in != null) {
                digests.load(in);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        String librarySha256 = digests.getProperty(platform + ".library");
        String bridgeSha256 = digests.getProperty(platform + ".bridge");
        if (librarySha256 == null || bridgeSha256 == null) {
            throw new UnsupportedOperationException("this Pyloros JAR has no bundled libraries for " + platform);
        }
        byte[] libraryDigest = NativeLibraries.parseDigest(librarySha256);
        byte[] bridgeDigest = NativeLibraries.parseDigest(bridgeSha256);
        try {
            Path target = directory.resolve("pyloros-" + platform + "-"
                    + librarySha256.substring(0, 16) + "-" + bridgeSha256.substring(0, 16));
            createDirectory(target, verifyTarget);
            String source = "natives/" + platform + "/";
            String library = libraryName(platform, "pyloros");
            String bridge = libraryName(platform, "pyloros_jni");
            return new BundledNatives(
                    extractFile(resources, source + library, libraryDigest, target.resolve(library)), librarySha256,
                    extractFile(resources, source + bridge, bridgeDigest, target.resolve(bridge)), bridgeSha256);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot extract the Pyloros libraries", e);
        }
    }

    private static String libraryName(String platform, String name) {
        if (platform.startsWith("windows-")) {
            return name + ".dll";
        }
        return "lib" + name + (platform.startsWith("macos-") ? ".dylib" : ".so");
    }

    private static void createDirectory(Path target, Consumer<Path> verifyTarget) throws IOException {
        try {
            // Windows inherits the ACL of the application's directory (or the creator's default DACL
            // if the parent has no inheritable ACEs).
            Files.createDirectory(target, permissions(target, "rwxr-xr-x"));
        } catch (FileAlreadyExistsException e) {
            // Extracted before (or pre-created); verifyTarget below checks it before any write.
        }
        // Always verify the target directory (whether newly created or pre-existing) before writing files.
        verifyTarget.accept(target);
    }

    private static Path extractFile(Function<String, InputStream> resources, String resource, byte[] digest,
                                    Path target) throws IOException {
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            return target;
        }
        byte[] content;
        try (InputStream in = resources.apply(resource)) {
            if (in == null) {
                throw new IllegalStateException(resource + " is missing; add the natives JAR for this platform");
            }
            content = in.readAllBytes();
        }
        if (!MessageDigest.isEqual(NativeLibraries.newSha256().digest(content), digest)) {
            throw new SecurityException("bundled library digest mismatch: " + resource);
        }
        Path part = target.resolveSibling(target.getFileName() + "." + UUID.randomUUID() + ".part");
        try {
            Files.createFile(part, permissions(part, "rw-r--r--"));
            try (FileChannel out = FileChannel.open(part, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    out.write(buffer);
                }
                // A power loss must not leave a truncated file under the final name.
                out.force(true);
            }
            moveIntoPlace(part, target);
        } finally {
            Files.deleteIfExists(part);
        }
        return target;
    }

    static void moveIntoPlace(Path part, Path target) throws IOException {
        try {
            Files.move(part, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            // Windows cannot replace a DLL that another process extracted and loaded meanwhile.
            if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                throw e;
            }
        }
    }

    static FileAttribute<?>[] permissions(Path path, String mode) {
        if (!path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return new FileAttribute<?>[0];
        }
        return new FileAttribute<?>[] {
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode))};
    }
}
