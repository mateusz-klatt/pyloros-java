package ie.klatt.pyloros.example;

import ie.klatt.pyloros.AccountKey;
import ie.klatt.pyloros.AuthenticationRequest;
import ie.klatt.pyloros.AuthenticationResult;
import ie.klatt.pyloros.NativeLibraries;
import ie.klatt.pyloros.Profile;
import ie.klatt.pyloros.RemoteClient;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Standalone release check. No demo mode, fallback keys or early approvals. */
public final class ReleaseApproval {
    private ReleaseApproval() {}

    public static void main(String[] args) {
        try {
            if (args.length != 5) {
                throw new IllegalArgumentException();
            }
            Profile profile = tokenProfile();
            AccountKey key = new AccountKey(profile, Files.readAllBytes(Path.of(args[4])));
            String context = releaseContext(profile);
            boolean verified = approve(Path.of(args[0]), args[1], args[2], Path.of(args[3]),
                    List.of(key), profile, text -> {
                        System.out.println(encryptPrompt(context + text));
                        System.out.flush();
                        if (System.out.checkError()) {
                            throw new IOException("Prompt display failed");
                        }
                    });
            if (verified) {
                System.out.println("Pyloros hardware approval VERIFIED (" + label(profile) + ")");
                return;
            }
        } catch (Exception | LinkageError error) {
            System.err.println("Approval unavailable (" + error.getClass().getSimpleName() + ")");
        }
        System.err.println("Pyloros denied publication.");
        System.exit(1);
    }

    // PIV is the default. Mastercard CDA binds only 4 challenge bytes (SECURITY.md); the owner
    // opts in per run and the environment review stays the primary control.
    static Profile tokenProfile() {
        return switch (required("TOKEN_PROFILE", "piv-p256|mastercard-cda")) {
            case "piv-p256" -> Profile.PIV_P256;
            case "mastercard-cda" -> Profile.MASTERCARD_CDA;
            default -> throw new IllegalArgumentException("Invalid token profile");
        };
    }

    static String label(Profile profile) {
        return profile == Profile.MASTERCARD_CDA ? "Mastercard CDA" : "PIV P-256";
    }

    private static String releaseContext(Profile profile) {
        String version = required("PROJECT_VERSION", "[0-9]+\\.[0-9]+\\.[0-9]+(-SNAPSHOT)?");
        String commit = required("GITHUB_SHA", "[0-9a-f]{40}");
        String run = required("GITHUB_RUN_ID", "[0-9]+");
        String attempt = required("GITHUB_RUN_ATTEMPT", "[0-9]+");
        boolean check = Boolean.parseBoolean(required("READER_ONLY", "true|false"));
        boolean publish = Boolean.parseBoolean(required("AUTO_PUBLISH", "true|false"));
        String action = check ? "Reader check only" : publish ? "Upload and publish" : "Upload for validation";
        return action + " | " + label(profile) + " | ie.klatt.pyloros:pyloros:" + version
                + "\nCommit " + commit + "\nRun " + run + " | attempt " + attempt + "\n";
    }

    private static String required(String name, String pattern) {
        String value = System.getenv(name);
        if (value == null || !value.matches(pattern)) {
            throw new IllegalArgumentException("Invalid release metadata");
        }
        return value;
    }

    @FunctionalInterface
    interface Display {
        void show(String text) throws Exception;
    }

    static boolean approve(Path dir, String libSha, String jniSha, Path config,
                           List<AccountKey> keys, Profile profile, Display display)
            throws Exception {
        for (AccountKey key : keys) {
            if (key.profile() != profile) {
                throw new IllegalArgumentException("Key profile differs from the requested profile");
            }
        }
        NativeLibraries.load(dir.resolve("libpyloros.so"), libSha,
                dir.resolve("libpyloros_jni.so"), jniSha);
        AuthenticationRequest request = AuthenticationRequest.builder()
                .account("maven-central").keys(keys).allowedProfiles(Set.of(profile))
                .allowResponseBeforeAck(false).build();
        boolean[] displayed = {false};
        try (RemoteClient client = RemoteClient.open(config)) {
            AuthenticationResult result = client.authenticate(request, prompt -> {
                String text = "Pyloros Maven Central | " + prompt.serverDns() + " | "
                        + prompt.comparisonCode() + " | " + prompt.remaining().toSeconds() + " seconds";
                display.show(text);
                displayed[0] = true;
            });
            return displayed[0] && result.isVerified() && !result.responseBeforeAck()
                    && result.profile().orElseThrow() == profile
                    && result.keyIndex().orElseThrow() < keys.size();
        }
    }

    // Public Actions logs must never contain the plaintext reader identity or comparison code.
    private static String encryptPrompt(String text) throws Exception {
        String recipient = System.getenv("PYLOROS_PROMPT_RECIPIENT");
        if (recipient == null || !recipient.matches("age1[a-z0-9]{58}")) {
            throw new IllegalArgumentException("Expected an age X25519 recipient");
        }
        Process process = new ProcessBuilder("age", "-a", "-r", recipient)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var input = process.getOutputStream()) {
                input.write((text + "\n").getBytes(StandardCharsets.UTF_8));
            }
            if (!process.waitFor(3, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("Prompt encryption failed");
            }
            String armor = new String(process.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
            if (!armor.startsWith("-----BEGIN AGE ENCRYPTED FILE-----")) {
                throw new IOException("Missing encrypted prompt");
            }
            return armor;
        } finally {
            process.destroyForcibly();
        }
    }
}
