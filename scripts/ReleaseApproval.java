package ie.klatt.pyloros.example;

import ie.klatt.pyloros.AccountKey;
import ie.klatt.pyloros.AuthenticationRequest;
import ie.klatt.pyloros.AuthenticationResult;
import ie.klatt.pyloros.NativeLibraries;
import ie.klatt.pyloros.Profile;
import ie.klatt.pyloros.RemoteClient;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Standalone release check. No demo mode, fallback keys or early approvals. */
public final class ReleaseApproval {
    private static final String BEGIN = "-----BEGIN PUBLIC KEY-----";
    private static final String END = "-----END PUBLIC KEY-----";
    private static final int MAX_KEYS = 16; // ABI 1.0, including both networks
    private static final int MAX_BUNDLE_BYTES = 48 * 1024;

    private ReleaseApproval() {}

    // PIV is the workflow default. Both EMV modes bind only four challenge bytes.
    // The operator opts in per run and the protected review remains the primary control.
    enum Mode {
        PIV("PIV P-256", Set.of(Profile.PIV_P256)),
        MASTERCARD("Mastercard CDA", Set.of(Profile.MASTERCARD_CDA)),
        EMV("Mastercard CDA or Visa fDDA", Set.of(Profile.MASTERCARD_CDA, Profile.VISA_FDDA));

        final String label;
        final Set<Profile> profiles;

        Mode(String label, Set<Profile> profiles) {
            this.label = label;
            this.profiles = profiles;
        }

        static Mode parse(String value) {
            return switch (value) {
                case "piv-p256" -> PIV;
                case "mastercard-cda" -> MASTERCARD;
                case "emv" -> EMV;
                default -> throw new IllegalArgumentException("Invalid token profile");
            };
        }
    }

    public static void main(String[] args) {
        try {
            Mode mode = Mode.parse(System.getenv("TOKEN_PROFILE"));
            if (args.length != (mode == Mode.EMV ? 6 : 5)) {
                throw new IllegalArgumentException();
            }
            List<AccountKey> keys = mode == Mode.EMV
                    ? emvKeys(Path.of(args[4]), Path.of(args[5]))
                    : List.of(new AccountKey(mode.profiles.iterator().next(), Files.readAllBytes(Path.of(args[4]))));
            String context = releaseContext(mode);
            boolean verified = approve(Path.of(args[0]), args[1], args[2], Path.of(args[3]),
                    keys, mode, text -> {
                        System.out.println(context + text);
                        System.out.flush();
                        if (System.out.checkError()) {
                            throw new IOException("Prompt display failed");
                        }
                    });
            if (verified) {
                System.out.println("Pyloros hardware approval VERIFIED (" + mode.label + ")");
                return;
            }
        } catch (Exception | LinkageError error) {
            System.err.println("Approval unavailable (" + error.getClass().getSimpleName() + ")");
        }
        System.err.println("Pyloros denied publication.");
        System.exit(1);
    }

    static List<AccountKey> emvKeys(Path mastercard, Path visa) throws IOException, GeneralSecurityException {
        List<AccountKey> keys = new ArrayList<>();
        Set<BigInteger> moduli = new HashSet<>();
        appendBundle(mastercard, Profile.MASTERCARD_CDA, keys, moduli);
        appendBundle(visa, Profile.VISA_FDDA, keys, moduli);
        return List.copyOf(keys);
    }

    private static void appendBundle(Path path, Profile profile, List<AccountKey> keys, Set<BigInteger> moduli)
            throws IOException, GeneralSecurityException {
        byte[] bytes;
        try (var stream = Files.newInputStream(path)) {
            bytes = stream.readNBytes(MAX_BUNDLE_BYTES + 1);
        }
        String text = new String(bytes, StandardCharsets.US_ASCII).replace("\r\n", "\n");
        if (bytes.length > MAX_BUNDLE_BYTES || text.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("Invalid key bundle");
        }
        int start = keys.size();
        StringBuilder body = null;
        for (String line : text.lines().toList()) {
            if (body == null) {
                if (!line.equals(BEGIN) || keys.size() >= MAX_KEYS) {
                    throw new IllegalArgumentException("Expected a public key");
                }
                body = new StringBuilder();
            } else if (line.equals(END)) {
                keys.add(emvKey(profile, body.toString(), moduli));
                body = null;
            } else {
                if (line.isEmpty() || body.length() + line.length() > 512) {
                    throw new IllegalArgumentException("Invalid public key data");
                }
                body.append(line);
            }
        }
        if (body != null || keys.size() == start) {
            throw new IllegalArgumentException("Incomplete public key bundle");
        }
    }

    private static AccountKey emvKey(Profile profile, String body, Set<BigInteger> moduli)
            throws GeneralSecurityException {
        byte[] der = Base64.getDecoder().decode(body);
        var key = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        BigInteger n = key.getModulus();
        BigInteger e = key.getPublicExponent();
        // Match the native EMV verifier's RSA bounds. Reject trailing DER, alternate
        // base64 encodings and reuse of a key even under another network label.
        if (!Arrays.equals(der, key.getEncoded()) || !Base64.getEncoder().encodeToString(der).equals(body)
                || n.bitLength() < 1024 || n.bitLength() > 2048 || !n.testBit(0)
                || !(e.equals(BigInteger.valueOf(3)) || e.equals(BigInteger.valueOf(65537)))
                || !moduli.add(n)) {
            throw new IllegalArgumentException("Invalid or duplicate EMV public key");
        }
        String encoded = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        String pem = BEGIN + "\n" + encoded + "\n" + END + "\n";
        return new AccountKey(profile, pem.getBytes(StandardCharsets.US_ASCII));
    }

    private static String releaseContext(Mode mode) {
        String version = required("PROJECT_VERSION", "[0-9]+\\.[0-9]+\\.[0-9]+(-SNAPSHOT)?");
        String commit = required("GITHUB_SHA", "[0-9a-f]{40}");
        String run = required("GITHUB_RUN_ID", "[0-9]+");
        String attempt = required("GITHUB_RUN_ATTEMPT", "[0-9]+");
        boolean check = Boolean.parseBoolean(required("READER_ONLY", "true|false"));
        boolean publish = Boolean.parseBoolean(required("AUTO_PUBLISH", "true|false"));
        String action = check ? "Reader check only" : publish ? "Upload and publish" : "Upload for validation";
        return action + " | " + mode.label + " | ie.klatt.pyloros:pyloros:" + version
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

    static AuthenticationRequest request(List<AccountKey> keys, Mode mode) {
        EnumSet<Profile> present = EnumSet.noneOf(Profile.class);
        keys.forEach(key -> present.add(key.profile()));
        if (!present.equals(mode.profiles)) {
            throw new IllegalArgumentException("Key profiles differ from the requested profiles");
        }
        return AuthenticationRequest.builder()
                .account("maven-central").keys(keys).allowedProfiles(mode.profiles)
                .allowResponseBeforeAck(false).build();
    }

    static boolean accepts(AuthenticationRequest request, boolean displayed, boolean verified,
                           boolean early, int index, Profile profile) {
        return displayed && verified && !early && index >= 0 && index < request.keys().size()
                && request.keys().get(index).profile() == profile && request.allowedProfiles().contains(profile);
    }

    static boolean approve(Path dir, String libSha, String jniSha, Path config,
                           List<AccountKey> keys, Mode mode, Display display)
            throws Exception {
        AuthenticationRequest request = request(keys, mode);
        NativeLibraries.load(dir.resolve("libpyloros.so"), libSha,
                dir.resolve("libpyloros_jni.so"), jniSha);
        boolean[] displayed = {false};
        try (RemoteClient client = RemoteClient.open(config)) {
            AuthenticationResult result = client.authenticate(request, prompt -> {
                String text = "Pyloros Maven Central | " + prompt.comparisonCode()
                        + " | " + prompt.remaining().toSeconds() + " seconds";
                display.show(text);
                displayed[0] = true;
            });
            return accepts(request, displayed[0], result.isVerified(), result.responseBeforeAck(),
                    result.keyIndex().orElse(-1), result.profile().orElse(null));
        }
    }
}
