package ie.klatt.pyloros.example;

import ie.klatt.pyloros.AccountKey;
import ie.klatt.pyloros.Profile;
import ie.klatt.pyloros.example.ReleaseApproval.Mode;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/** Exercises the publication gate with the real JNI bridge and a temporary loopback reader. */
public final class ReleaseApprovalSmoke {
    private static final Pattern CODE = Pattern.compile("\\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\\b");
    private static final String BAD_DIGEST = "00".repeat(32);

    private ReleaseApprovalSmoke() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException("Expected native directory, library digest and JNI digest");
        }
        Path dir = Path.of(args[0]);
        for (String scenario : new String[] {"verified", "rejected", "not-verified", "timeout", "cancel"}) {
            checkScenario(dir, args[1], args[2], scenario);
            System.out.println("PASS " + scenario);
        }
        checkEmv(dir, args[1], args[2]);
    }

    private static String pem(byte[] der) {
        return "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END PUBLIC KEY-----\n";
    }

    private static void rejectBundle(Path mc, Path visa, String left, String right) throws Exception {
        Files.writeString(mc, left);
        Files.writeString(visa, right);
        try {
            ReleaseApproval.emvKeys(mc, visa);
            throw new AssertionError("Invalid EMV registry accepted");
        } catch (IllegalArgumentException | GeneralSecurityException expected) {
            // Invalid input rejects the entire registry, including any earlier valid keys.
        }
    }

    private static void checkEmv(Path dir, String libSha, String jniSha) throws Exception {
        if (Mode.parse("emv") != Mode.EMV || Mode.parse("piv-p256") != Mode.PIV
                || Mode.parse("mastercard-cda") != Mode.MASTERCARD) {
            throw new AssertionError("Wrong approval mode");
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < 17; i++) {
            entries.add(pem(generator.generateKeyPair().getPublic().getEncoded()));
        }
        String first = entries.get(0);
        String other = entries.get(1);
        String ec = pem(KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic().getEncoded());
        Path mc = dir.resolve("test-mc.pem");
        Path visa = dir.resolve("test-visa.pem");
        for (String invalid : List.of("", " ", ec, first + ec, first.repeat(2),
                first + first.replace("\n", "\r\n"), first.replace("PUBLIC", "PRIVATE"),
                first.replace("PUBLIC", "RSA PUBLIC"), first.replace("END", "BROKEN"),
                first.replace("\n", "\r"), first + "extra", first + "\n" + entries.get(2),
                first.replace("-----BEGIN PUBLIC KEY-----\n", "-----BEGIN PUBLIC KEY-----\n!"),
                first + "A".repeat(48 * 1024))) {
            rejectBundle(mc, visa, invalid, other);
            rejectBundle(mc, visa, other, invalid);
        }
        rejectBundle(mc, visa, first, first.replace("\n", "\r\n"));
        rejectBundle(mc, visa, first, String.join("", entries.subList(1, 17)));
        Files.writeString(mc, (first + other).replace("\n", "\r\n"));
        Files.writeString(visa, String.join("", entries.subList(2, 16)).stripTrailing());
        List<AccountKey> keys = ReleaseApproval.emvKeys(mc, visa);
        var request = ReleaseApproval.request(keys, Mode.EMV);
        if (keys.size() != 16 || !request.allowedProfiles().equals(Set.of(Profile.MASTERCARD_CDA, Profile.VISA_FDDA))) {
            throw new AssertionError("Wrong EMV profile set");
        }
        for (int index = 0; index < keys.size(); index++) {
            Profile expected = index < 2 ? Profile.MASTERCARD_CDA : Profile.VISA_FDDA;
            if (!keys.get(index).equals(new AccountKey(expected, entries.get(index).getBytes(StandardCharsets.US_ASCII)))) {
                throw new AssertionError("Changed the EMV registry order");
            }
            for (Profile profile : Profile.values()) {
                if (ReleaseApproval.accepts(request, true, true, false, index, profile) != (expected == profile)) {
                    throw new AssertionError("Misattributed EMV result");
                }
            }
        }
        Profile card = Profile.MASTERCARD_CDA;
        if (ReleaseApproval.accepts(request, false, true, false, 0, card)
                || ReleaseApproval.accepts(request, true, false, false, 0, card)
                || ReleaseApproval.accepts(request, true, true, true, 0, card)
                || ReleaseApproval.accepts(request, true, true, false, -1, card)
                || ReleaseApproval.accepts(request, true, true, false, keys.size(), card)
                || ReleaseApproval.accepts(request, true, true, false, 0, null)) {
            throw new AssertionError("Invalid EMV approval accepted");
        }
        for (List<AccountKey> incomplete : List.of(keys.subList(0, 2), keys.subList(2, 16))) {
            try {
                ReleaseApproval.request(incomplete, Mode.EMV);
                throw new AssertionError("EMV accepted a missing network");
            } catch (IllegalArgumentException expected) {
                // Both allowlists are mandatory for a mixed-profile attempt.
            }
        }
        var legacy = ReleaseApproval.request(List.of(keys.get(0)), Mode.MASTERCARD);
        if (!legacy.allowedProfiles().equals(Set.of(card))) {
            throw new AssertionError("Legacy profile broadened");
        }
        System.out.println("PASS EMV bundle validation, profile and approval checks");

        // A genuine PIV proof over the loopback connection must not satisfy the EMV mode.
        try (DemoSimulation sim = DemoSimulation.start(DemoSimulation.Scenario.VERIFIED, 8000)) {
            AtomicInteger prompts = new AtomicInteger();
            boolean approved = ReleaseApproval.approve(dir, libSha, jniSha, sim.configPath(), keys, Mode.EMV,
                    text -> {
                        if (!CODE.matcher(text).find()) {
                            throw new AssertionError("Missing comparison code");
                        }
                        prompts.incrementAndGet();
                        sim.onPromptFlushed();
                    });
            if (approved || prompts.get() != 1) {
                throw new AssertionError("Expected one EMV prompt and no approval");
            }
            sim.verifyServerHealthy();
        }
        System.out.println("PASS loopback PIV proof refused in EMV mode");
    }

    private static void checkScenario(Path dir, String libSha, String jniSha, String scenario)
            throws Exception {
        boolean success = scenario.equals("verified");
        boolean cancel = scenario.equals("cancel");
        int timeout = scenario.equals("timeout") ? 1500 : 8000;
        Path temporary;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (DemoSimulation sim = DemoSimulation.start(DemoSimulation.Scenario.parse(scenario), timeout);
             PrintStream display = new PrintStream(output, false, StandardCharsets.UTF_8)) {
            temporary = sim.configPath().getParent();
            if (success) {
                // Run both negative checks before this JVM has loaded either library.
                rejectProfileMismatch(dir, libSha, jniSha, sim);
                rejectDigest(dir, BAD_DIGEST, jniSha, sim);
                rejectDigest(dir, libSha, BAD_DIGEST, sim);
                System.out.println("PASS native and JNI digest mismatch refused");
                output.reset();
            }
            AtomicInteger prompts = new AtomicInteger();
            Thread caller = Thread.currentThread();
            ReleaseApproval.Display afterDisplay = text -> {
                display.println(text);
                display.flush();
                if (!CODE.matcher(output.toString(StandardCharsets.UTF_8)).find()) {
                    throw new AssertionError("Prompt acknowledged without a comparison code");
                }
                prompts.incrementAndGet();
                sim.onPromptFlushed();
                if (cancel) {
                    caller.interrupt();
                }
            };
            boolean approved;
            try {
                approved = ReleaseApproval.approve(dir, libSha, jniSha, sim.configPath(),
                        sim.enrolledKeys(), Mode.PIV, afterDisplay);
            } finally {
                if (cancel) {
                    Thread.interrupted();
                }
            }
            if (approved != success || prompts.get() != 1) {
                throw new AssertionError("Unexpected release decision or prompt count for " + scenario);
            }
            if (success) {
                sim.verifyServerHealthy();
            }
        }
        if (Files.exists(temporary)) {
            throw new AssertionError("Temporary credentials remained after " + scenario);
        }
    }

    private static void rejectProfileMismatch(Path dir, String libSha, String jniSha,
                                              DemoSimulation sim) throws Exception {
        try {
            // PIV keys must never satisfy a Mastercard request, and the check runs before loading.
            ReleaseApproval.approve(dir, libSha, jniSha, sim.configPath(), sim.enrolledKeys(),
                    Mode.MASTERCARD,
                    text -> { throw new AssertionError("Prompt after profile mismatch"); });
            throw new AssertionError("Expected a key profile mismatch");
        } catch (IllegalArgumentException expected) {
            System.out.println("PASS key profile mismatch refused");
        }
    }

    private static void rejectDigest(Path dir, String libSha, String jniSha, DemoSimulation sim)
            throws Exception {
        try {
            ReleaseApproval.approve(dir, libSha, jniSha, sim.configPath(), sim.enrolledKeys(),
                    Mode.PIV,
                    text -> { throw new AssertionError("Prompt after digest mismatch"); });
            throw new AssertionError("Expected a native library verification error");
        } catch (SecurityException expected) {
            // Both libraries must pass verification before an authentication attempt can begin.
        }
    }
}
