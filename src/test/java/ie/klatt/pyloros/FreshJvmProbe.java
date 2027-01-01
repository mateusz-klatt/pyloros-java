package ie.klatt.pyloros;

import java.io.IOException;
import java.lang.ref.Reference;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.Provider;
import java.security.Security;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;

/**
 * Checks that need a JVM in which Pyloros was never loaded. Started as a
 * child process by {@link FreshJvmTest}; prints one line and exits 0 on success.
 */
public final class FreshJvmProbe {
    private FreshJvmProbe() {}

    public static void main(String[] args) throws Exception {
        Path mockConfig = Path.of(TestNatives.windows() ? "C:\\pyloros\\remote.conf" : "/etc/pyloros/remote.conf");
        switch (args[0]) {
            case "abi-reject" -> {
                try {
                    TestNatives.load();
                    fail("loaded a library with an unsupported ABI");
                } catch (UnsatisfiedLinkError e) {
                    // Verify no part of the API is usable after a failed initialization.
                    expect(IllegalStateException.class, "open after failed ABI init",
                            () -> RemoteClient.open(mockConfig));
                    if (TestNatives.windows()) {
                        expect(SecurityException.class, "Windows reload must fail permanently",
                                TestNatives::load);
                    }
                    System.out.println("probe ok");
                }
            }
            case "fresh-load" -> {
                try {
                    RemoteClient.open(mockConfig);
                    fail("opened before load");
                } catch (IllegalStateException expected) {
                    // not loaded yet
                }
                try {
                    Path bridge = TestNatives.bridge();
                    NativeLibraries.load(TestNatives.library(), "00".repeat(32),
                            bridge, TestNatives.sha256(bridge));
                    fail("loaded with a wrong digest");
                } catch (SecurityException expected) {
                    // digest mismatch, nothing loaded
                }
                TestNatives.load();
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "loader-checks" -> {
                loaderChecks(TestNatives.library(), TestNatives.bridge());
                System.out.println("probe ok");
            }
            case "no-sha256" -> {
                // Before the providers go: on Windows this copies the files.
                Path lib = TestNatives.library();
                Path bridge = TestNatives.bridge();
                for (Provider provider : Security.getProviders()) {
                    Security.removeProvider(provider.getName());
                }
                String digest = "00".repeat(32);
                requireMessage(expect(IllegalStateException.class, "load without SHA-256",
                        () -> NativeLibraries.load(lib, digest, bridge, digest)), "SHA-256");
                expect(IllegalStateException.class, "open after the refusal",
                        () -> RemoteClient.open(mockConfig));
                System.out.println("probe ok");
            }
            case "release-once" -> {
                // Nothing is loaded here, so every native call fails. The second run must not make one.
                for (boolean client : new boolean[] {true, false}) {
                    NativeHandle handle = new NativeHandle(1, client);
                    expect(UnsatisfiedLinkError.class, "first release", handle::run);
                    handle.run();
                }
                System.out.println("probe ok");
            }
            case "unknown-user-name" -> {
                // Java sets this value if the user ID has no account name.
                System.setProperty("user.name", "?");
                TestNatives.load();
                System.out.println("probe ok");
            }
            case "another-library-first" -> {
                // The same functions under the same name, but from a file whose digest nobody checked.
                System.load(args[1]);
                requireMessage(expect(UnsatisfiedLinkError.class, "load after another libpyloros",
                        TestNatives::load), "next to the bridge; it may have loaded another one before");
                expect(IllegalStateException.class, "open after the refusal",
                        () -> RemoteClient.open(mockConfig));
                System.out.println("probe ok");
            }
            case "bridge-alone" -> {
                // The system looks for the library by its name and finds the one that is loaded already.
                System.load(TestNatives.library().toString());
                requireMessage(expect(UnsatisfiedLinkError.class, "bridge without a library next to it",
                        () -> System.load(args[1])), "next to the bridge; it may have loaded another one before");
                System.out.println("probe ok");
            }
            case "bridge-without-its-class" -> {
                // JNI_OnLoad looks for NativeApi with the class loader of the caller. This one does not know the SDK.
                URL[] classPath = {FreshJvmProbe.class.getProtectionDomain().getCodeSource().getLocation(),
                        Path.of(args[1]).toUri().toURL()};
                try (URLClassLoader other = new URLClassLoader(classPath, ClassLoader.getPlatformClassLoader())) {
                    Method load = other.loadClass(FreshJvmProbe.class.getName()).getMethod("load", String.class);
                    Throwable refusal = expect(InvocationTargetException.class, "bridge without its class",
                            () -> load.invoke(null, TestNatives.bridge().toString())).getCause();
                    if (!refusal.getClass().getName().equals(args[2])) {
                        fail("refused for another reason: " + refusal);
                    }
                }
                System.out.println("probe ok");
            }
            case "expect-refuse" -> {
                Path candLib = Path.of(args[1]);
                String libSha = args[2];
                Path candBridge = Path.of(args[3]);
                String bridgeSha = args[4];
                Throwable refusal = expect(SecurityException.class, "load of " + candLib,
                        () -> NativeLibraries.load(candLib, libSha, candBridge, bridgeSha));
                if (args.length > 5) {
                    requireMessage(refusal, args[5]);
                }
                expect(IllegalStateException.class, "open after the refusal of " + candLib,
                        () -> RemoteClient.open(mockConfig));
                System.out.println("probe ok");
            }
            case "expect-allow" -> {
                Path candLib = Path.of(args[1]);
                String libSha = args[2];
                Path candBridge = Path.of(args[3]);
                String bridgeSha = args[4];
                NativeLibraries.load(candLib, libSha, candBridge, bridgeSha);
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "win-normal-user" -> {
                // Only an administrator can write there, so this account is a normal user.
                Path directory = Path.of(args[1]).getParent();
                expect(AccessDeniedException.class, "a new file in " + directory,
                        () -> Files.createFile(directory.resolve("new-file")));
                loadCopy(args);
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "win-held-files" -> {
                loadCopy(args);
                expectHeldFiles(Path.of(args[1]), Path.of(args[3]));
                // Windows lets a program rename a loaded library, so the refusals come from the open files.
                Path other = Path.of(args[5]);
                System.load(other.toString());
                Files.move(other, other.resolveSibling("renamed.dll"));
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "win-mapped-file" -> {
                MappedByteBuffer view = mapForWriting(Path.of(args[5]));
                // The same byte again: the view can write, and the digest stays right.
                view.put(0, view.get(0));
                requireMessage(expect(SecurityException.class, "load of a file that is mapped for writing",
                        () -> loadCopy(args)), "without write/delete sharing");
                expect(IllegalStateException.class, "open after the refusal",
                        () -> RemoteClient.open(mockConfig));
                Reference.reachabilityFence(view);
                System.out.println("probe ok");
            }
            case "win-lookalike" -> {
                // It has the name pyloros.dll but none of its functions.
                System.load(args[5]);
                loadCopy(args);
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "bundled-load" -> {
                NativeLibraries.loadBundled(Path.of(args[1]));
                NativeLibraries.loadBundled(Path.of(args[1]));
                RemoteClient.open(mockConfig).close();
                System.out.println("probe ok");
            }
            case "bundled-refuse" -> {
                expect(SecurityException.class, "bundled load from " + args[1],
                        () -> NativeLibraries.loadBundled(Path.of(args[1])));
                expect(IllegalStateException.class, "open after refused bundled load",
                        () -> RemoteClient.open(mockConfig));
                System.out.println("probe ok");
            }
            case "win-native-raw-refuse" -> {
                System.load(args[1]);
                byte[] coreSha = HexFormat.of().parseHex(args[4]);
                int rc = NativeApi.loadCore(args[2], args[3], coreSha);
                if (rc != -4 && rc != -5) {
                    fail("expected PYLOROS_WIN_ERR_PATH (-4) or OPEN (-5), got " + rc);
                }
                int retryRc = NativeApi.loadCore(args[2], args[3], coreSha);
                if (retryRc != -2) {
                    fail("expected PYLOROS_WIN_ERR_POISONED (-2) on retry, got " + retryRc);
                }
                System.out.println("probe ok");
            }
            default -> fail("unknown probe");
        }
    }

    /** Called in a copy of this class that another class loader made. */
    public static void load(String library) {
        System.load(library);
    }

    interface Call {
        void run() throws Exception;
    }

    private static Throwable expect(Class<? extends Throwable> type, String what, Call call) {
        Throwable thrown = null;
        try {
            call.run();
        } catch (Throwable t) {
            thrown = t;
        }
        if (thrown == null) {
            fail(what + ": no " + type.getSimpleName());
        }
        if (!type.isInstance(thrown)) {
            fail(what + ": got " + thrown);
        }
        return thrown;
    }

    private static void requireMessage(Throwable refusal, String part) {
        if (!String.valueOf(refusal.getMessage()).contains(part)) {
            fail("refused for another reason: " + refusal);
        }
    }

    /** Library, its digest, bridge and its digest, as {@link WindowsLibraryCopy} passes them. */
    private static void loadCopy(String[] args) {
        NativeLibraries.load(Path.of(args[1]), args[2], Path.of(args[3]), args[4]);
    }

    private static void expectHeldFiles(Path library, Path bridge) {
        for (Path file : List.of(library, bridge)) {
            expect(FileSystemException.class, "write to " + file,
                    () -> FileChannel.open(file, StandardOpenOption.WRITE).close());
            expect(FileSystemException.class, "rename " + file,
                    () -> Files.move(file, file.resolveSibling("moved.dll")));
            expect(FileSystemException.class, "delete " + file, () -> Files.delete(file));
        }
        Path directory = library.getParent();
        expect(FileSystemException.class, "rename " + directory,
                () -> Files.move(directory, directory.resolveSibling("moved")));
    }

    /** The view stays writable after the file itself is closed. */
    private static MappedByteBuffer mapForWriting(Path file) throws IOException {
        try (FileChannel writer = FileChannel.open(file, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            return writer.map(FileChannel.MapMode.READ_WRITE, 0, writer.size());
        }
    }

    /** Every refusal path of NativeLibraries.load, before anything is loaded. */
    private static void loaderChecks(Path lib, Path bridge) throws Exception {
        String libSha = TestNatives.sha256(lib);
        String bridgeSha = TestNatives.sha256(bridge);
        Path dir = lib.getParent();
        String name = lib.getFileName().toString();
        String bridgeName = bridge.getFileName().toString();
        expect(IllegalArgumentException.class, "relative path",
                () -> NativeLibraries.load(Path.of(name), libSha, bridge, bridgeSha));
        expect(IllegalArgumentException.class, "relative bridge",
                () -> NativeLibraries.load(lib, libSha, Path.of(bridgeName), bridgeSha));
        expect(IllegalArgumentException.class, "not normalized",
                () -> NativeLibraries.load(dir.resolve("..").resolve(dir.getFileName()).resolve(name), libSha,
                        bridge, bridgeSha));
        expect(IllegalArgumentException.class, "bridge not normalized",
                () -> NativeLibraries.load(lib, libSha,
                        dir.resolve("..").resolve(dir.getFileName()).resolve(bridgeName), bridgeSha));
        expect(IllegalArgumentException.class, "two directories",
                () -> NativeLibraries.load(lib, libSha, dir.getParent().resolve(bridgeName), bridgeSha));
        expect(IllegalArgumentException.class, "digest not hex",
                () -> NativeLibraries.load(lib, "zz".repeat(32), bridge, bridgeSha));
        expect(IllegalArgumentException.class, "digest too short",
                () -> NativeLibraries.load(lib, "00".repeat(31), bridge, bridgeSha));
        if (TestNatives.windows()) {
            expect(SecurityException.class, "UNC library path",
                    () -> NativeLibraries.load(Path.of("\\\\server\\share\\pyloros.dll"), libSha,
                            Path.of("\\\\server\\share\\pyloros_jni.dll"), bridgeSha));
            checkWindowsExtendedPaths(dir, name, bridgeName, libSha, bridgeSha);
            expect(SecurityException.class, "missing directory",
                    () -> NativeLibraries.load(dir.resolve("missing").resolve(name), libSha,
                            dir.resolve("missing").resolve(bridgeName), bridgeSha));
            return;
        }
        expect(SecurityException.class, "missing directory",
                () -> NativeLibraries.load(dir.resolve("missing").resolve(name), libSha,
                        dir.resolve("missing").resolve(bridgeName), bridgeSha));
        expect(SecurityException.class, "parent is a file",
                () -> NativeLibraries.load(lib.resolve(name), libSha, lib.resolve(bridgeName), bridgeSha));

        // The modules of the JDK are a file system without owners and modes.
        Path modules = Path.of(URI.create("jrt:/java.base"));
        requireMessage(expect(SecurityException.class, "another file system",
                () -> NativeLibraries.load(modules.resolve(name), libSha, modules.resolve(bridgeName), bridgeSha)),
                "POSIX file attributes are unavailable");

        // Scratch directories next to the build output, which is not writable by others.
        Path work = Files.createTempDirectory(dir.getParent(), "probe");
        Files.setPosixFilePermissions(work, PosixFilePermissions.fromString("rwx------"));
        try {
            Path open = Files.createDirectory(work.resolve("group-writable"));
            Files.copy(lib, open.resolve(name));
            Files.copy(bridge, open.resolve(bridgeName));
            Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwx---"));
            expect(SecurityException.class, "group-writable directory",
                    () -> NativeLibraries.load(open.resolve(name), libSha, open.resolve(bridgeName), bridgeSha));
            Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
            Files.setPosixFilePermissions(open.resolve(name), PosixFilePermissions.fromString("rw----rw-"));
            expect(SecurityException.class, "world-writable file",
                    () -> NativeLibraries.load(open.resolve(name), libSha, open.resolve(bridgeName), bridgeSha));

            if (MacAccessLists.isMacOsName(System.getProperty("os.name"))) {
                accessListChecks(work, lib, libSha, bridge, bridgeSha);
            }

            Path odd = Files.createDirectory(work.resolve("odd"));
            Files.createDirectory(odd.resolve(name));
            Files.createSymbolicLink(odd.resolve(bridgeName), bridge);
            expect(SecurityException.class, "library is a directory",
                    () -> NativeLibraries.load(odd.resolve(name), libSha, odd.resolve(bridgeName), bridgeSha));
            Path okLib = Files.createDirectory(work.resolve("link"));
            Files.copy(lib, okLib.resolve(name));
            Files.createSymbolicLink(okLib.resolve(bridgeName), bridge);
            expect(SecurityException.class, "bridge is a symlink",
                    () -> NativeLibraries.load(okLib.resolve(name), libSha, okLib.resolve(bridgeName), bridgeSha));

            Path locked = Files.createDirectory(work.resolve("unreadable"));
            Files.copy(lib, locked.resolve(name));
            Files.copy(bridge, locked.resolve(bridgeName));
            Files.setPosixFilePermissions(locked.resolve(name), PosixFilePermissions.fromString("---------"));
            expect(SecurityException.class, "unreadable library",
                    () -> NativeLibraries.load(locked.resolve(name), libSha, locked.resolve(bridgeName), bridgeSha));
            Files.setPosixFilePermissions(locked.resolve(name), PosixFilePermissions.fromString("rw-------"));
        } finally {
            try (var walk = Files.walk(work)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    /** The owner and the mode of everything here are safe; only the access list is not. */
    private static void accessListChecks(Path work, Path lib, String libSha, Path bridge, String bridgeSha)
            throws Exception {
        Path parent = Files.createDirectory(work.resolve("access-list"));
        Path dir = Files.createDirectory(parent.resolve("dir"));
        Path ownLib = Files.copy(lib, dir.resolve(lib.getFileName()));
        Path ownBridge = Files.copy(bridge, dir.resolve(bridge.getFileName()));
        for (Path target : List.of(ownLib, ownBridge, dir, parent)) {
            String right = Files.isDirectory(target) ? "delete_child" : "write";
            MacAccessListsTest.chmod("+a", "everyone allow " + right, target);
            requireMessage(expect(SecurityException.class, "access list of " + target.getFileName(),
                    () -> NativeLibraries.load(ownLib, libSha, ownBridge, bridgeSha)), "access list");
            MacAccessListsTest.chmod("-N", target);
        }
        // With harmless entries the check goes on to the digest.
        MacAccessListsTest.chmod("+a", "everyone deny delete", dir);
        MacAccessListsTest.chmod("+a", "everyone allow read", ownLib);
        requireMessage(expect(SecurityException.class, "digest after harmless entries",
                () -> NativeLibraries.load(ownLib, "00".repeat(32), ownBridge, bridgeSha)), "digest");
        MacAccessListsTest.chmod("-N", dir);
    }

    /**
     * JDK 17 rejects {@code \\?\} in {@link Path#of} with {@link InvalidPathException};
     * JDK 21 parses {@code \\?\UNC\server\share\...} into UNC {@code \\server\share\...}
     * (which {@link NativeLibraries#load} refuses with {@link SecurityException}) and
     * strips {@code \\?\} from {@code \\?\C:\...} to a normal drive path without prefix.
     */
    private static void checkWindowsExtendedPaths(Path dir, String name, String bridgeName,
                                                  String libSha, String bridgeSha) {
        try {
            Path uncLib = Path.of("\\\\?\\UNC\\server\\share\\pyloros.dll");
            Path uncBridge = Path.of("\\\\?\\UNC\\server\\share\\pyloros_jni.dll");
            expect(SecurityException.class, "\\\\?\\UNC library path",
                    () -> NativeLibraries.load(uncLib, libSha, uncBridge, bridgeSha));
        } catch (InvalidPathException expectedOnJdk17) {
            // JDK 17 rejects '?' before NativeLibraries.load is entered.
        }
        Path missingDir = dir.resolve("missing-ext");
        try {
            Path extLib = Path.of("\\\\?\\" + missingDir.resolve(name));
            Path extBridge = Path.of("\\\\?\\" + missingDir.resolve(bridgeName));
            if (extLib.toString().startsWith("\\\\?\\")) {
                expect(SecurityException.class, "unstripped \\\\?\\ prefix",
                        () -> NativeLibraries.load(extLib, libSha, extBridge, bridgeSha));
            } else {
                // JDK 21 stripped \\?\ to a regular drive path, checked as a normal path.
                expect(SecurityException.class, "stripped \\\\?\\ missing directory",
                        () -> NativeLibraries.load(extLib, libSha, extBridge, bridgeSha));
            }
        } catch (InvalidPathException expectedOnJdk17) {
            // JDK 17 rejects '?' before NativeLibraries.load is entered.
        }
    }

    private static void fail(String why) {
        System.out.println("probe FAIL " + why);
        System.exit(1);
    }
}
