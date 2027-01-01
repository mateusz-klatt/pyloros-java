package ie.klatt.pyloros;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/**
 * Loads libpyloros and the JNI bridge from one protected directory, after
 * checking each file's SHA-256.
 *
 * <p>On POSIX, libpyloros is loaded first by full path, then the bridge. The
 * system gives the bridge a libpyloros by name, so {@code JNI_OnLoad} checks
 * that it is the file next to the bridge, and then checks the ABI.
 *
 * <p>On Windows, both DLLs must reside in one protected directory on a directly
 * mounted local disk. The bridge imports only Windows system DLLs (never
 * {@code pyloros.dll}). Java rejects UNC and device prefixes before and after
 * {@link Path#toRealPath}, opens both DLLs without write/delete sharing, checks
 * both SHA-256 digests before loading anything, holds both handles across
 * {@code System.load(bridge)} and {@code NativeApi.loadCore}, and keeps the
 * bridge handle open for the lifetime of the JVM. {@code loadCore} independently
 * verifies direct local-disk mounting ({@code GetDriveTypeW}, {@code QueryDosDeviceW},
 * {@code FileRemoteProtocolInfo}, {@code GetFinalPathNameByHandleW}), raw DACLs,
 * directory chain, core SHA-256, module identity, and ABI. Because mapped network
 * drives ({@code Z:\}) and {@code subst} aliases are detected natively inside
 * {@code loadCore} after {@code System.load(bridge)}, applications must never
 * place either DLL on a network or {@code subst} drive. Any failure after the
 * bridge is loaded refuses permanently in that JVM.
 */
public final class NativeLibraries {
    static final int WIN_OK = 0;
    static final int WIN_ERR_PATH = -4;
    static final int WIN_ERR_ACL = -6;
    static final int WIN_ERR_LOAD = -8;
    static final int WIN_ERR_SYMBOL = -10;
    static final int WIN_ERR_ABI = -11;

    private static final String EXTENDED_OPEN_OPTION_CLASS = "com.sun.nio.file.ExtendedOpenOption";

    private static final Set<AclEntryPermission> FORBIDDEN_WINDOWS_BUNDLE_DIR_PERMISSIONS = EnumSet.of(
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.APPEND_DATA,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.DELETE,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER);

    private static final Set<AclEntryPermission> FORBIDDEN_WINDOWS_PARENT_DIR_PERMISSIONS = EnumSet.of(
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.DELETE,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER);

    // Broad well-known Windows groups whose localized English names are refused early from Java.
    // OpenJDK formats empty-domain SIDs such as S-1-1-0 as "\Everyone", so isBroadWindowsPrincipal
    // strips an optional leading backslash before lookup. Never use an English allowlist here
    // (localized Windows uses e.g. BUILTIN\Administratorzy); the native bridge remains authoritative
    // via Win32 SIDs on every Windows language version.
    private static final Set<String> BROAD_WINDOWS_PRINCIPALS = Set.of(
            "everyone",
            "builtin\\users",
            "builtin\\guests",
            "nt authority\\authenticated users",
            "nt authority\\interactive",
            "nt authority\\network",
            "nt authority\\anonymous logon",
            "application package authority\\all application packages",
            "application package authority\\all restricted application packages");

    static final WindowsDirOps DEFAULT_WINDOWS_DIR_OPS = new WindowsDirOps() {
        @Override
        public Path toRealPath(Path path) throws IOException {
            return path.toRealPath();
        }

        @Override
        public boolean isRealDirectory(Path path) throws IOException {
            return isRealDirectoryAttributes(
                    Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS));
        }

        @Override
        public WindowsDirectoryAcl readWindowsDirectoryAcl(Path path) throws IOException {
            return NativeLibraries.readWindowsDirectoryAcl(
                    Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS));
        }
    };

    static final Ops DEFAULT_OPS = new Ops() {
        @Override
        public boolean isWindows() {
            return isWindowsOsName(System.getProperty("os.name", ""));
        }

        @Override
        public Path toRealPath(Path path) throws IOException {
            return path.toRealPath();
        }

        @Override
        public boolean isRegularFile(Path path) throws IOException {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                    .isRegularFile();
        }

        @Override
        public FileChannel openNoShare(Path path) throws IOException {
            return openNoShareChannel(path);
        }

        @Override
        public void loadLibrary(String path) {
            System.load(path);
        }

        @Override
        public int loadCore(String bridgePath, String corePath, byte[] coreSha256) {
            return NativeApi.loadCore(bridgePath, corePath, coreSha256);
        }
    };

    private static final Loader DEFAULT = new Loader(DEFAULT_OPS);

    private NativeLibraries() {}

    /**
     * Loads and verifies the native {@code libpyloros} library and JNI bridge from one directory.
     *
     * @param library       absolute path of libpyloros.so, libpyloros.dylib or pyloros.dll
     * @param librarySha256 expected SHA-256 of that file, hex
     * @param bridge        absolute path of the JNI bridge in the same directory
     * @param bridgeSha256  expected SHA-256 of the bridge, hex
     */
    public static void load(Path library, String librarySha256, Path bridge, String bridgeSha256) {
        DEFAULT.load(library, librarySha256, bridge, bridgeSha256);
    }

    /**
     * Extracts the libraries from the {@code natives-<platform>} JAR on the class path and loads them.
     *
     * <p>The files go to a subdirectory of {@code directory} and stay there for the next start.
     * The rules of {@link #load} apply to the directory, so a shared temporary directory is refused.
     * On Windows, Java checks before writing that {@code directory} and its ancestors are real
     * non-reparse directories with readable, non-empty DACLs that do not grant write, delete, or
     * ACL-change permissions to broad groups (such as {@code Everyone}, {@code BUILTIN\Users}, or
     * {@code NT AUTHORITY\Authenticated Users}), and checks the extraction subdirectory the same
     * way before writing any file into it. Because {@code AclFileAttributeView} exposes localized
     * account names rather than raw SIDs, maps a NULL DACL to an empty list, and omits unsupported
     * or conditional ACE types, the native bridge still performs the authoritative Win32 SID, raw
     * DACL, local-disk, and parent-chain checks before loading {@code pyloros.dll}. Choose a
     * directory inside the user profile, never {@code ProgramData} or a shared directory.
     *
     * <p>The digests come from the main JAR. They detect changed files on disk, not a replaced JAR.
     *
     * @param directory existing absolute directory that other users cannot change
     * @throws UnsupportedOperationException if this release has no libraries for the platform
     * @throws IllegalStateException         if the natives JAR is missing, or another library is loaded
     * @throws SecurityException             if the directory, a digest or an extracted file is refused
     */
    public static void loadBundled(Path directory) {
        BundledNatives files = extractBundled(
                directory,
                BundledNatives.platform(System.getProperty("os.name", ""), System.getProperty("os.arch", "")),
                NativeLibraries.class::getResourceAsStream,
                DEFAULT_OPS.isWindows(),
                DEFAULT_WINDOWS_DIR_OPS);
        load(files.library(), files.librarySha256(), files.bridge(), files.bridgeSha256());
    }

    static BundledNatives extractBundled(Path directory, String platform,
                                         Function<String, InputStream> resources,
                                         boolean windows, WindowsDirOps winDirOps) {
        checkBundleDirectory(directory, windows, winDirOps);
        return BundledNatives.extract(directory, platform, resources,
                target -> checkExistingBundleTarget(target, windows, winDirOps));
    }

    static void checkBundleDirectory(Path directory, boolean windows, WindowsDirOps winDirOps) {
        Objects.requireNonNull(directory, "directory");
        if (windows) {
            checkDirectoryWindows(directory, winDirOps);
            return;
        }
        if (!directory.isAbsolute() || !directory.normalize().equals(directory)) {
            throw new IllegalArgumentException("directory must be absolute and normalized");
        }
        checkDirectoryPosix(directory);
    }

    static void checkExistingBundleTarget(Path target, boolean windows, WindowsDirOps winDirOps) {
        if (windows) {
            checkDirectoryWindows(target, winDirOps);
        } else {
            checkDirectoryPosix(target);
        }
    }

    static boolean isRealDirectoryAttributes(BasicFileAttributes attrs) {
        return attrs.isDirectory() && !attrs.isSymbolicLink() && !attrs.isOther();
    }

    static WindowsDirectoryAcl readWindowsDirectoryAcl(AclFileAttributeView view) throws IOException {
        if (view == null) {
            return null;
        }
        return new WindowsDirectoryAcl(view.getOwner(), view.getAcl());
    }

    static void checkDirectoryWindows(Path directory, WindowsDirOps ops) {
        validateWindowsInputPath(directory);
        Path resolved;
        try {
            resolved = ops.toRealPath(directory);
        } catch (IOException e) {
            throw new SecurityException("Windows library directory cannot be resolved", e);
        }
        String rawResolved = resolved.toString();
        rejectWindowsUncOrDevicePath(rawResolved);
        if (!isWindowsDriveAbsolutePath(rawResolved)) {
            throw new SecurityException("resolved Windows library directory must be drive-absolute");
        }
        String expectedNorm = directory.toString().replace('/', '\\');
        String resolvedNorm = rawResolved.replace('/', '\\');
        if (!resolvedNorm.equalsIgnoreCase(expectedNorm)) {
            throw new SecurityException(
                    "Windows library directory must not use symlinks, junctions, or short names");
        }
        checkWindowsDirectoryChain(expectedNorm, ops);
        if (!resolvedNorm.equals(expectedNorm)) {
            checkWindowsDirectoryChain(resolvedNorm, ops);
        }
    }

    private static void checkWindowsDirectoryChain(String normalizedDir, WindowsDirOps ops) {
        String current = normalizedDir;
        boolean immediate = true;
        while (current != null) {
            checkWindowsDirectoryNode(Path.of(current), immediate, ops);
            current = windowsParent(current);
            immediate = false;
        }
    }

    private static void checkWindowsDirectoryNode(Path dir, boolean immediate, WindowsDirOps ops) {
        try {
            if (!ops.isRealDirectory(dir)) {
                throw new SecurityException("Windows library directory or ancestor is not a real directory");
            }
            checkWindowsDirectoryAcl(ops.readWindowsDirectoryAcl(dir), immediate);
        } catch (IOException e) {
            throw new SecurityException("Windows library directory permissions are not readable", e);
        }
    }

    static void checkWindowsDirectoryAcl(WindowsDirectoryAcl acl, boolean immediate) {
        if (acl == null || acl.owner() == null) {
            throw new SecurityException("Windows library directory ACL or owner is unavailable");
        }
        if (isBroadWindowsPrincipal(acl.owner())) {
            throw new SecurityException("Windows library directory has an untrusted owner");
        }
        List<AclEntry> entries = acl.entries();
        if (entries == null || entries.isEmpty()) {
            throw new SecurityException("Windows library directory has an empty or NULL DACL");
        }
        Set<AclEntryPermission> forbidden = immediate
                ? FORBIDDEN_WINDOWS_BUNDLE_DIR_PERMISSIONS
                : FORBIDDEN_WINDOWS_PARENT_DIR_PERMISSIONS;
        for (AclEntry entry : entries) {
            checkWindowsAclEntry(entry, immediate, forbidden);
        }
    }

    private static void checkWindowsAclEntry(AclEntry entry, boolean immediate,
                                             Set<AclEntryPermission> forbidden) {
        if (entry == null) {
            throw new SecurityException("Windows library directory has an invalid ACL entry");
        }
        AclEntryType type = entry.type();
        if (type == AclEntryType.DENY) {
            return;
        }
        if (type != AclEntryType.ALLOW) {
            throw new SecurityException("Windows library directory has an unsupported ACL entry type");
        }
        if (isNonApplyingInheritOnly(entry.flags(), immediate)) {
            return;
        }
        if (isBroadWindowsPrincipal(entry.principal())
                && !Collections.disjoint(entry.permissions(), forbidden)) {
            throw new SecurityException(
                    "Windows library directory or ancestor grants write, delete, or ACL permissions to a broad group");
        }
    }

    private static boolean isNonApplyingInheritOnly(Set<AclEntryFlag> flags, boolean immediate) {
        if (!flags.contains(AclEntryFlag.INHERIT_ONLY)) {
            return false;
        }
        if (!immediate) {
            return true;
        }
        return !flags.contains(AclEntryFlag.FILE_INHERIT)
                && !flags.contains(AclEntryFlag.DIRECTORY_INHERIT);
    }

    static boolean isBroadWindowsPrincipal(UserPrincipal principal) {
        if (principal == null) {
            return true;
        }
        String name = principal.getName();
        if (name == null || name.isBlank()) {
            return true;
        }
        String normalized = name.trim().toLowerCase(Locale.ROOT);
        if (normalized.startsWith("\\")) {
            normalized = normalized.substring(1);
        }
        return BROAD_WINDOWS_PRINCIPALS.contains(normalized);
    }

    static void requireLoaded() {
        DEFAULT.requireLoaded();
    }

    record WindowsDirectoryAcl(UserPrincipal owner, List<AclEntry> entries) {}

    /** Package-private directory inspection seam so Windows pre-write checks are unit-tested on any host. */
    interface WindowsDirOps {
        Path toRealPath(Path path) throws IOException;

        boolean isRealDirectory(Path path) throws IOException;

        WindowsDirectoryAcl readWindowsDirectoryAcl(Path path) throws IOException;
    }

    /** Package-private OS abstraction so Windows orchestration can be unit-tested on any host. */
    interface Ops {
        boolean isWindows();

        Path toRealPath(Path path) throws IOException;

        boolean isRegularFile(Path path) throws IOException;

        FileChannel openNoShare(Path path) throws IOException;

        void loadLibrary(String path);

        int loadCore(String bridgePath, String corePath, byte[] coreSha256);
    }

    /** Isolated loader state machine; {@link #DEFAULT} is immutable and always uses {@link #DEFAULT_OPS}. */
    static final class Loader {
        private final Ops ops;
        private Path loadedLibrary;
        private Path loadedBridge;
        private byte[] loadedLibraryDigest;
        private byte[] loadedBridgeDigest;
        private FileChannel heldBridgeChannel;
        private boolean permanentlyFailed;

        Loader(Ops ops) {
            this.ops = Objects.requireNonNull(ops, "ops");
        }

        synchronized void load(Path library, String librarySha256, Path bridge, String bridgeSha256) {
            Objects.requireNonNull(library, "library");
            Objects.requireNonNull(bridge, "bridge");
            byte[] libDigest = parseDigest(librarySha256);
            byte[] bridgeDigest = parseDigest(bridgeSha256);
            if (permanentlyFailed) {
                throw new SecurityException("Pyloros native initialization failed permanently in this JVM");
            }
            if (loadedLibrary != null) {
                // A repeated call must name the same files and the same verified digests.
                if (loadedLibrary.equals(library) && loadedBridge.equals(bridge)
                        && MessageDigest.isEqual(loadedLibraryDigest, libDigest)
                        && MessageDigest.isEqual(loadedBridgeDigest, bridgeDigest)) {
                    return;
                }
                throw new IllegalStateException("a different Pyloros library is already loaded");
            }
            if (ops.isWindows()) {
                loadWindows(library, libDigest, bridge, bridgeDigest);
            } else {
                loadPosix(library, libDigest, bridge, bridgeDigest);
            }
            loadedLibrary = library;
            loadedBridge = bridge;
            loadedLibraryDigest = libDigest;
            loadedBridgeDigest = bridgeDigest;
        }

        synchronized void requireLoaded() {
            if (loadedLibrary == null) {
                throw new IllegalStateException("call NativeLibraries.load first");
            }
        }

        synchronized boolean isBridgeChannelOpen() {
            return heldBridgeChannel != null && heldBridgeChannel.isOpen();
        }

        synchronized void closeHeldChannelForTests() {
            closeQuietly(heldBridgeChannel);
            heldBridgeChannel = null;
        }

        private void loadPosix(Path library, byte[] libDigest, Path bridge, byte[] bridgeDigest) {
            if (!library.isAbsolute() || !bridge.isAbsolute()
                    || !library.normalize().equals(library) || !bridge.normalize().equals(bridge)) {
                throw new IllegalArgumentException("library paths must be absolute and normalized");
            }
            if (!Objects.equals(library.getParent(), bridge.getParent())) {
                throw new IllegalArgumentException("library and bridge must share one directory");
            }
            // Check and load exactly the real files: on macOS a parent may be a link.
            Path directory = checkDirectoryPosix(library.getParent());
            Path realLibrary = directory.resolve(library.getFileName());
            Path realBridge = directory.resolve(bridge.getFileName());
            verifyPosix(realLibrary, libDigest);
            verifyPosix(realBridge, bridgeDigest);
            ops.loadLibrary(realLibrary.toString());
            ops.loadLibrary(realBridge.toString());
            requireAbi(NativeApi.abiVersion());
        }

        private void loadWindows(Path library, byte[] libDigest, Path bridge, byte[] bridgeDigest) {
            validateWindowsInputPath(library);
            validateWindowsInputPath(bridge);
            if (!sameWindowsParent(library.toString(), bridge.toString())) {
                throw new IllegalArgumentException("library and bridge must share one directory");
            }
            Path realLib = resolveRealWindowsPath(library);
            Path realBridge = resolveRealWindowsPath(bridge);
            if (!sameWindowsParent(realLib.toString(), realBridge.toString())) {
                throw new SecurityException("library and bridge must resolve to one directory");
            }
            loadWindowsResolved(realLib, libDigest, realBridge, bridgeDigest);
        }

        private Path resolveRealWindowsPath(Path path) {
            Path resolved;
            try {
                resolved = ops.toRealPath(path);
            } catch (IOException e) {
                throw new SecurityException("library path cannot be resolved", e);
            }
            String raw = resolved.toString();
            rejectWindowsUncOrDevicePath(raw);
            if (!isWindowsDriveAbsolutePath(raw)) {
                throw new SecurityException("resolved library path must be drive-absolute");
            }
            return resolved;
        }

        private void loadWindowsResolved(Path realLib, byte[] libDigest, Path realBridge,
                                         byte[] bridgeDigest) {
            // Keep bridgeChannel open for the lifetime of the JVM once System.load(bridge)
            // succeeds (even if loadCore subsequently refuses); keep coreChannel open across
            // System.load(bridge) and loadCore so neither file can be swapped between the
            // Java pre-check and native verification.
            FileChannel bridgeChannel = openRegularNoShare(realBridge);
            FileChannel coreChannel = null;
            try {
                verifyChannelDigest(bridgeChannel, bridgeDigest);
                coreChannel = openRegularNoShare(realLib);
                verifyChannelDigest(coreChannel, libDigest);
            } catch (IOException e) {
                closeQuietly(coreChannel);
                closeQuietly(bridgeChannel);
                throw new SecurityException("library is not readable", e);
            } catch (RuntimeException | Error t) {
                closeQuietly(coreChannel);
                closeQuietly(bridgeChannel);
                throw t;
            }
            try {
                loadBridgeAndCore(realBridge, bridgeChannel, realLib, libDigest);
            } finally {
                // coreChannel was opened read-only for the pre-load window; once loadCore
                // returns (holding its own permanent native handle on success or poisoning
                // on failure), closing Java's pre-check handle must never diverge Java/JNI.
                closeQuietly(coreChannel);
                if (heldBridgeChannel != bridgeChannel) {
                    closeQuietly(bridgeChannel);
                }
            }
        }

        private void loadBridgeAndCore(Path realBridge, FileChannel bridgeChannel,
                                       Path realLib, byte[] libDigest) {
            boolean bridgeLoaded = false;
            boolean succeeded = false;
            try {
                ops.loadLibrary(realBridge.toString());
                bridgeLoaded = true;
                heldBridgeChannel = bridgeChannel;
                int rc = ops.loadCore(realBridge.toString(), realLib.toString(), libDigest);
                if (rc == WIN_ERR_ABI) {
                    throw new UnsatisfiedLinkError("unsupported Pyloros ABI");
                }
                if (rc == WIN_ERR_LOAD || rc == WIN_ERR_SYMBOL) {
                    throw new UnsatisfiedLinkError("failed to load or bind pyloros.dll (rc=" + rc + ")");
                }
                if (rc == WIN_ERR_PATH) {
                    throw new SecurityException(
                            "Windows library path must reside on a directly mounted local disk without "
                            + "subst aliases, mapped network drives, 8.3 short names, or reparse points (rc=-4)");
                }
                if (rc == WIN_ERR_ACL) {
                    throw new SecurityException(
                            "Windows library or ancestor directory ACL/owner is untrusted (rc=-6); "
                            + "install both DLLs in a directory whose entire parent chain to the drive root "
                            + "grants write/add-file/delete/delete-child/DAC/owner rights only to the "
                            + "current user, SYSTEM, Administrators, or TrustedInstaller");
                }
                if (rc != WIN_OK) {
                    throw new SecurityException("Windows native library verification failed (rc=" + rc + ")");
                }
                succeeded = true;
            } finally {
                if (bridgeLoaded && !succeeded) {
                    permanentlyFailed = true;
                }
            }
        }

        private FileChannel openRegularNoShare(Path realPath) {
            try {
                if (!ops.isRegularFile(realPath)) {
                    throw new SecurityException("library is not a regular file");
                }
                return ops.openNoShare(realPath);
            } catch (IOException | UnsupportedOperationException e) {
                throw new SecurityException("library cannot be opened without write/delete sharing", e);
            }
        }
    }

    /** {@code JNI_OnLoad} has checked the same. Every minor version of ABI 1 is enough. */
    static void requireAbi(int version) {
        if ((version >>> 16) != (Abi.VERSION_1_0 >>> 16)) {
            throw new UnsatisfiedLinkError("unsupported Pyloros ABI");
        }
    }

    static boolean isWindowsOsName(String osName) {
        return osName != null && osName.toLowerCase(Locale.ROOT).startsWith("windows");
    }

    static boolean isWindowsUncOrDevicePath(String raw) {
        if (raw.length() >= 2 && isSeparator(raw.charAt(0)) && isSeparator(raw.charAt(1))) {
            return true;
        }
        return raw.length() >= 4 && isSeparator(raw.charAt(0))
                && raw.charAt(1) == '?' && raw.charAt(2) == '?' && isSeparator(raw.charAt(3));
    }

    static boolean isWindowsDriveAbsolutePath(String raw) {
        if (raw.length() < 3) {
            return false;
        }
        char drive = raw.charAt(0);
        boolean letter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
        return letter && raw.charAt(1) == ':' && isSeparator(raw.charAt(2)) && raw.indexOf(':', 2) < 0;
    }

    static void rejectWindowsUncOrDevicePath(String raw) {
        if (isWindowsUncOrDevicePath(raw)) {
            throw new SecurityException("UNC and device paths are refused");
        }
    }

    static void validateWindowsInputPath(Path path) {
        String raw = path.toString();
        rejectWindowsUncOrDevicePath(raw);
        if (!isWindowsDriveAbsolutePath(raw) || !path.normalize().equals(path) || hasDotSegments(raw)) {
            throw new IllegalArgumentException("library paths must be drive-absolute and normalized");
        }
    }

    private static boolean hasDotSegments(String raw) {
        int start = 3;
        int len = raw.length();
        while (start <= len) {
            int end = start;
            while (end < len && !isSeparator(raw.charAt(end))) {
                end++;
            }
            int segLen = end - start;
            if ((segLen == 1 && raw.charAt(start) == '.')
                    || (segLen == 2 && raw.charAt(start) == '.' && raw.charAt(start + 1) == '.')) {
                return true;
            }
            start = end + 1;
        }
        return false;
    }

    private static boolean sameWindowsParent(String a, String b) {
        String pa = windowsParent(a);
        String pb = windowsParent(b);
        return pa != null && pb != null && pa.equalsIgnoreCase(pb);
    }

    static String windowsParent(String raw) {
        String norm = raw.replace('/', '\\');
        int lastSep = norm.lastIndexOf('\\');
        if (lastSep < 2 || lastSep == norm.length() - 1) {
            return null;
        }
        return lastSep == 2 ? norm.substring(0, 3) : norm.substring(0, lastSep);
    }

    private static boolean isSeparator(char ch) {
        return ch == '\\' || ch == '/';
    }

    static FileChannel openNoShareChannel(Path path) throws IOException {
        OpenOption noWrite = resolveExtendedOpenOption(EXTENDED_OPEN_OPTION_CLASS, "NOSHARE_WRITE");
        OpenOption noDelete = resolveExtendedOpenOption(EXTENDED_OPEN_OPTION_CLASS, "NOSHARE_DELETE");
        return FileChannel.open(path, StandardOpenOption.READ, noWrite, noDelete);
    }

    /**
     * Resolves {@code com.sun.nio.file.ExtendedOpenOption} constants reflectively
     * so compilation under {@code --release 17 -Xlint:all -Werror} stays warning-free
     * while still failing closed if the JDK lacks share-mode options.
     */
    static OpenOption resolveExtendedOpenOption(String className, String constantName) {
        try {
            Object[] constants = Class.forName(className).getEnumConstants();
            if (constants != null) {
                for (Object c : constants) {
                    if (c instanceof OpenOption opt && ((Enum<?>) c).name().equals(constantName)) {
                        return opt;
                    }
                }
            }
        } catch (ClassNotFoundException e) {
            throw new SecurityException("Windows share-mode option unavailable: " + constantName, e);
        }
        throw new SecurityException("Missing Windows share-mode option: " + constantName);
    }

    private static void verifyChannelDigest(FileChannel channel, byte[] expected) throws IOException {
        MessageDigest md = newSha256();
        ByteBuffer buf = ByteBuffer.allocate(65536);
        while (channel.read(buf) > 0) {
            buf.flip();
            md.update(buf);
            buf.clear();
        }
        if (!MessageDigest.isEqual(md.digest(), expected)) {
            throw new SecurityException("library digest mismatch");
        }
    }

    private static void closeQuietly(FileChannel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // Best-effort cleanup on failure.
            }
        }
    }

    /** Returns the real path of the directory. Both paths have been checked. */
    private static Path checkDirectoryPosix(Path dir) {
        try {
            BasicFileAttributes a = Files.readAttributes(dir, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!a.isDirectory()) {
                throw new SecurityException("library directory is not a directory");
            }
            // Linux reports a link as writable by everybody, so this refuses links there. macOS does not.
            checkChainPosix(dir);
            Path real = dir.toRealPath();
            // Not a repetition, even if both paths are the same: it notices a directory that somebody
            // swapped before removing their own access list entry.
            checkChainPosix(real);
            return real;
        } catch (IOException e) {
            throw new SecurityException("library directory is not readable", e);
        }
    }

    /** The directory and every parent must be safe from other users. */
    private static void checkChainPosix(Path dir) throws IOException {
        List<Path> chain = new ArrayList<>();
        for (Path p = dir; p != null; p = p.getParent()) {
            checkNotWritableByOthers(p);
            chain.add(0, p);
        }
        // The root comes first: nobody can swap a directory once those above it have passed.
        MacAccessLists.check(chain);
    }

    private static void checkNotWritableByOthers(Path p) throws IOException {
        checkNotWritableByOthers(p, Path.of("/proc/self"));
    }

    /** For {@code process} see {@link #isOwnerTrusted}. */
    static void checkNotWritableByOthers(Path p, Path process) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(p, PosixFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new SecurityException("POSIX file attributes are unavailable");
        }
        PosixFileAttributes a = view.readAttributes();
        if (!isOwnerTrusted(p, a.owner().getName(), process)) {
            throw new SecurityException("library location has an untrusted owner");
        }
        Set<PosixFilePermission> perms = a.permissions();
        if (perms.contains(PosixFilePermission.GROUP_WRITE)
                || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
            throw new SecurityException("library location is writable by other users");
        }
    }

    /** Only root and the current account. */
    static boolean isOwnerTrusted(Path p, String name, Path process) throws IOException {
        if (Files.isDirectory(process)) {
            // Linux: a user ID can have no name, for example in a container. The directory /proc/self
            // always belongs to the effective user.
            Object owner = Files.getAttribute(p, "unix:uid", LinkOption.NOFOLLOW_LINKS);
            return owner.equals(0) || owner.equals(Files.getAttribute(process, "unix:uid"));
        }
        return name.equals("root") || name.equals(System.getProperty("user.name"));
    }

    static byte[] parseDigest(String expectedHex) {
        Objects.requireNonNull(expectedHex, "expected SHA-256");
        byte[] expected;
        try {
            expected = HexFormat.of().parseHex(expectedHex.toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("expected SHA-256 is not hex", e);
        }
        if (expected.length != 32) {
            throw new IllegalArgumentException("expected SHA-256 must be 32 bytes");
        }
        return expected;
    }

    static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void verifyPosix(Path file, byte[] expected) {
        try {
            BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile()) {
                throw new SecurityException("library is not a regular file");
            }
            checkNotWritableByOthers(file);
            MacAccessLists.check(List.of(file));
            MessageDigest md = newSha256();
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
            throw new SecurityException("library is not readable", e);
        }
    }
}
