package ie.klatt.pyloros.example;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
                        sim.enrolledKeys(), ie.klatt.pyloros.Profile.PIV_P256, afterDisplay);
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
                    ie.klatt.pyloros.Profile.MASTERCARD_CDA,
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
                    ie.klatt.pyloros.Profile.PIV_P256,
                    text -> { throw new AssertionError("Prompt after digest mismatch"); });
            throw new AssertionError("Expected a native library verification error");
        } catch (SecurityException expected) {
            // Both libraries must pass verification before an authentication attempt can begin.
        }
    }
}
