package ie.klatt.pyloros;

import java.nio.file.Path;

/**
 * Checks that need a JVM in which Pyloros was never loaded. Started as a
 * child process by {@link FreshJvmTest}; prints one line and exits 0 on success.
 */
public final class FreshJvmProbe {
    private FreshJvmProbe() {}

    public static void main(String[] args) throws Exception {
        Path lib = TestNatives.library();
        Path bridge = TestNatives.bridge();
        switch (args[0]) {
            case "abi-reject" -> {
                try {
                    TestNatives.load();
                    fail("loaded a library with an unsupported ABI");
                } catch (UnsatisfiedLinkError e) {
                    System.out.println("probe ok");
                }
            }
            case "fresh-load" -> {
                try {
                    RemoteClient.open(Path.of("/etc/pyloros/remote.conf"));
                    fail("opened before load");
                } catch (IllegalStateException expected) {
                    // not loaded yet
                }
                try {
                    NativeLibraries.load(lib, "00".repeat(32), bridge, TestNatives.sha256(bridge));
                    fail("loaded with a wrong digest");
                } catch (SecurityException expected) {
                    // digest mismatch, nothing loaded
                }
                TestNatives.load();
                RemoteClient.open(Path.of("/etc/pyloros/remote.conf")).close();
                System.out.println("probe ok");
            }
            default -> fail("unknown probe");
        }
    }

    private static void fail(String why) {
        System.out.println("probe FAIL " + why);
        System.exit(1);
    }
}
