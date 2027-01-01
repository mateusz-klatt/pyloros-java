package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** {@link Attempt} with scripted native answers, also with some that the library should never give. */
@Tag("mock") // closing an attempt releases a made-up token
class AttemptTest {
    private static final int[] PENDING = {Abi.PENDING, Abi.NO_KEY, 0, 0};
    private static final int[] PROMPT = {Abi.PROMPT, Abi.NO_KEY, 0, 0};
    private static final int[] TIMEOUT = {105, Abi.NO_KEY, 0, 0};
    private static final int[] VERIFIED = {Abi.VERIFIED, 0, Profile.PIV_P256.bit, 0};

    /** What the attempt did, in this order. */
    private final List<String> calls = new ArrayList<>();
    private int promptReturnCode = Abi.OK;
    private String host = "reader.example.test";
    private String code = "7K3M-Q9TZ";

    @BeforeAll
    static void load() throws Exception {
        TestNatives.load();
    }

    private AuthenticationResult run(BooleanSupplier cancelled, int[]... polls) {
        AuthenticationRequest request = AuthenticationRequest.builder().account("scripted")
                .addKey(new AccountKey(Profile.PIV_P256, "synthetic".getBytes(StandardCharsets.US_ASCII))).build();
        Iterator<int[]> script = List.of(polls).iterator();
        try (Attempt attempt = new Attempt(Long.MAX_VALUE, request) {
            @Override
            int poll(int[] out) {
                System.arraycopy(script.next(), 0, out, 0, out.length);
                return Abi.OK;
            }

            @Override
            int getPrompt(long[] ids, int[] sizes, byte[] dns, byte[] comparison) {
                ids[0] = 7;
                ids[1] = 14_000;
                sizes[0] = host.length();
                sizes[1] = code.length();
                System.arraycopy(host.getBytes(StandardCharsets.ISO_8859_1), 0, dns, 0, host.length());
                System.arraycopy(code.getBytes(StandardCharsets.ISO_8859_1), 0, comparison, 0, code.length());
                return promptReturnCode;
            }

            @Override
            int acknowledge(long promptId) {
                calls.add("ack " + promptId);
                return Abi.OK;
            }

            @Override
            boolean cancel() {
                calls.add("cancel");
                return true;
            }
        }) {
            return attempt.run(prompt -> calls.add("show " + prompt.serverDns()), cancelled);
        }
    }

    @Test
    void showsAndAcknowledgesThePromptOnce() {
        AuthenticationResult result = run(() -> false, PENDING, PROMPT, PROMPT, VERIFIED);
        assertTrue(result.isVerified(), result::toString);
        assertEquals(List.of("show reader.example.test", "ack 7"), calls);
    }

    @Test
    void showsNothingAfterACancel() {
        assertEquals(Outcome.TIMEOUT, run(() -> true, PROMPT, TIMEOUT).outcome());
        assertEquals(List.of("cancel"), calls);
    }

    @Test
    void waitsForTheResultWhenThePromptIsOver() {
        promptReturnCode = Abi.E_RESOLVED;
        assertEquals(Outcome.TIMEOUT, run(() -> false, PROMPT, TIMEOUT).outcome());
        assertEquals(List.of(), calls);
    }

    @Test
    void anInterruptBetweenTwoPollsCancelsAndStaysVisible() {
        try {
            // The first question is too early for the interrupt, so the pause after the poll notices it.
            run(() -> {
                boolean interrupted = Thread.currentThread().isInterrupted();
                Thread.currentThread().interrupt();
                return interrupted;
            }, PENDING, TIMEOUT);
        } finally {
            assertTrue(Thread.interrupted());
        }
        assertEquals(List.of("cancel"), calls);
    }

    @Test
    void acceptsEveryKindOfCharacterInAHostName() {
        host = "az.AZ-09.example.test";
        run(() -> false, PROMPT, TIMEOUT);
        assertEquals(List.of("show " + host, "ack 7"), calls);
    }

    @ParameterizedTest
    // Nothing at all, the neighbours of the allowed characters, and one that is not ASCII.
    @ValueSource(strings = {"", ",", "/", ":", "@", "[", "`", "{", "\u00e9"})
    void refusesAnyOtherHostName(String other) {
        host = other;
        refusesThePrompt();
    }

    @ParameterizedTest
    @ValueSource(strings = {"7K3MAQ9TZ", "7K3M-Q9T-", "7K3M-Q9TU", "7K3M-Q9Tz"})
    void refusesAnotherFormOfTheComparisonCode(String other) {
        code = other;
        refusesThePrompt();
    }

    private void refusesThePrompt() {
        assertEquals(Outcome.PROTOCOL_ERROR, run(() -> false, PROMPT).outcome());
        assertEquals(List.of("cancel"), calls);
    }

    @ParameterizedTest(name = "state {0}, key {1}, profile {2}, flags {3}")
    @CsvSource({
        // A failure must not name a key, a profile or a flag.
        "105,  0, 0, 0",
        "105, -1, 1, 0",
        "105, -1, 0, 1",
        // A success needs a key of the account and its profile.
        "100, -1, 1, 0",
        "100,  1, 1, 0",
        "100,  0, 8, 0",
    })
    void refusesAResultThatContradictsItself(int state, int key, int profile, int flags) {
        int[] result = {state, key, profile, flags};
        assertEquals(Outcome.CONTRACT_ERROR, run(() -> false, PROMPT, result).outcome());
    }
}
