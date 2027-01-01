package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The checks of the JNI bridge itself. The SDK never passes such arguments, so these tests call the
 * native methods directly.
 */
@Tag("mock") // uses the scenarios of the test double
class NativeApiTest {
    private static final byte[] ACCOUNT = ascii("mock:hang");

    private static long client;

    @BeforeAll
    static void openClient() throws Exception {
        TestNatives.load();
        long[] out = new long[1];
        assertEquals(Abi.OK, NativeApi.clientOpen(config("remote.conf"), out));
        client = out[0];
    }

    @AfterAll
    static void releaseClient() {
        assertEquals(Abi.OK, NativeApi.clientRelease(client));
    }

    @Test
    void clientOpenRefusesBadArguments() {
        assertEquals(Abi.E_ARGUMENT, NativeApi.clientOpen(config("remote.conf"), null));
        assertEquals(Abi.E_ARGUMENT, NativeApi.clientOpen(config("remote.conf"), new long[0]));
        for (byte[] path : new byte[][] {null, {}, longConfig(4097)}) {
            refusesClient(Abi.E_ARGUMENT, path);
        }
    }

    @Test
    void attemptStartRefusesBadArguments() {
        assertEquals(Abi.E_ARGUMENT, start(client, ACCOUNT, profiles(1), pems(1), null));
        assertEquals(Abi.E_ARGUMENT, start(client, ACCOUNT, profiles(1), pems(1), new long[0]));

        refusesAttempt(Abi.E_KEY, ACCOUNT, null, pems(1));
        refusesAttempt(Abi.E_KEY, ACCOUNT, profiles(1), null);
        refusesAttempt(Abi.E_KEY, ACCOUNT, profiles(0), pems(0));
        refusesAttempt(Abi.E_KEY, ACCOUNT, profiles(17), pems(17));
        refusesAttempt(Abi.E_KEY, ACCOUNT, profiles(2), pems(1));

        for (byte[] account : new byte[][] {null, {}, filled(257)}) {
            refusesAttempt(Abi.E_ARGUMENT, account, profiles(1), pems(1));
        }
        for (byte[] pem : new byte[][] {null, {}, filled(16385)}) {
            refusesAttempt(Abi.E_KEY, ACCOUNT, profiles(2), new byte[][] {ascii("synthetic"), pem});
        }
    }

    @Test
    void acceptsTheLargestArguments() {
        long[] out = new long[1];
        assertEquals(Abi.OK, NativeApi.clientOpen(longConfig(4096), out));
        assertEquals(Abi.OK, NativeApi.clientRelease(out[0]));

        byte[][] pems = pems(16);
        pems[15] = filled(16384);
        assertEquals(Abi.OK, start(client, filled(256), profiles(16), pems, out));
        assertEquals(Abi.OK, NativeApi.attemptRelease(out[0]));
    }

    @Test
    void refusesTokensThatAreNotPositive() {
        long attempt = startedAttempt(ACCOUNT);
        // The test double ignores the top bit. It would accept these tokens if the bridge passed them on.
        for (long token : new long[] {0, attempt | Long.MIN_VALUE}) {
            assertEquals(Abi.E_HANDLE, NativeApi.attemptPoll(token, new int[4]));
            assertEquals(Abi.E_HANDLE,
                    NativeApi.attemptGetPrompt(token, new long[2], new int[2], new byte[256], new byte[12]));
            assertEquals(Abi.E_HANDLE, NativeApi.attemptAck(token, 1));
            assertEquals(Abi.E_HANDLE, NativeApi.attemptCancel(token));
            assertEquals(Abi.E_HANDLE, NativeApi.attemptRelease(token));
        }
        for (long token : new long[] {0, client | Long.MIN_VALUE}) {
            assertEquals(Abi.E_HANDLE, start(token, ACCOUNT, profiles(1), pems(1), new long[1]));
            assertEquals(Abi.E_HANDLE, NativeApi.clientClose(token, 0));
            assertEquals(Abi.E_HANDLE, NativeApi.clientRelease(token));
        }
        assertEquals(Abi.OK, NativeApi.attemptRelease(attempt));
    }

    @Test
    void releasesTokensThatDoNotFitInALong() {
        // The test double has 64 places. Without the release they would run out.
        for (int i = 0; i < 65; i++) {
            refusesClient(Abi.E_INTERNAL, config("big-handle.conf"));
            refusesAttempt(Abi.E_INTERNAL, ascii("mock:big-handle"), profiles(1), pems(1));
        }
    }

    @Test
    void refusesASuccessWithoutAToken() {
        refusesClient(Abi.E_INTERNAL, config("zero-handle.conf"));
        refusesAttempt(Abi.E_INTERNAL, ascii("mock:zero-handle"), profiles(1), pems(1));
    }

    @Test
    void attemptPollRefusesAShortArray() {
        long attempt = startedAttempt(ACCOUNT);
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptPoll(attempt, null));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptPoll(attempt, new int[3]));
        assertEquals(Abi.OK, NativeApi.attemptRelease(attempt));
    }

    @Test
    void attemptGetPromptRefusesShortArrays() {
        long attempt = attemptWithPrompt("mock:hang");
        long[] ids = new long[2];
        int[] sizes = new int[2];
        byte[] dns = new byte[256];
        byte[] code = new byte[12];
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, null, sizes, dns, code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, null, dns, code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, sizes, null, code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, sizes, dns, null));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, new long[1], sizes, dns, code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, new int[1], dns, code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, sizes, new byte[255], code));
        assertEquals(Abi.E_ARGUMENT, NativeApi.attemptGetPrompt(attempt, ids, sizes, dns, new byte[11]));
        assertEquals(Abi.OK, NativeApi.attemptGetPrompt(attempt, ids, sizes, dns, code));
        assertEquals(Abi.OK, NativeApi.attemptRelease(attempt));
    }

    @ParameterizedTest
    @ValueSource(strings = {"mock:huge-host", "mock:huge-code"})
    void copiesNothingFromAPromptThatIsLargerThanItsBuffers(String account) {
        long attempt = attemptWithPrompt(account);
        long[] ids = new long[2];
        int[] sizes = new int[2];
        byte[] dns = new byte[256];
        byte[] code = new byte[12];
        assertEquals(Abi.E_INTERNAL, NativeApi.attemptGetPrompt(attempt, ids, sizes, dns, code));
        assertArrayEquals(new long[2], ids);
        assertArrayEquals(new int[2], sizes);
        assertArrayEquals(new byte[256], dns);
        assertArrayEquals(new byte[12], code);
        assertEquals(Abi.OK, NativeApi.attemptRelease(attempt));
    }

    @Test
    void clientCloseRefusesANegativeWait() {
        assertEquals(Abi.E_ARGUMENT, NativeApi.clientClose(client, -1));
        // The client is still open.
        assertEquals(Abi.OK, NativeApi.attemptRelease(startedAttempt(ACCOUNT)));
    }

    private static int start(long client, byte[] account, int[] profiles, byte[][] pems, long[] out) {
        return NativeApi.attemptStart(client, 0, account, profiles, pems, Profile.PIV_P256.bit, out);
    }

    private static long startedAttempt(byte[] account) {
        long[] out = new long[1];
        assertEquals(Abi.OK, start(client, account, profiles(1), pems(1), out));
        return out[0];
    }

    private static long attemptWithPrompt(String account) {
        long attempt = startedAttempt(ascii(account));
        int[] result = new int[4];
        // The test double needs only a few polls. The limit turns an endless wait into a failed test.
        for (int polls = 0; polls < 10 && result[0] != Abi.PROMPT; polls++) {
            assertEquals(Abi.OK, NativeApi.attemptPoll(attempt, result));
        }
        assertEquals(Abi.PROMPT, result[0]);
        return attempt;
    }

    private static void refusesClient(int code, byte[] path) {
        long[] out = {7};
        assertEquals(code, NativeApi.clientOpen(path, out));
        assertEquals(0, out[0]);
    }

    private static void refusesAttempt(int code, byte[] account, int[] profiles, byte[][] pems) {
        long[] out = {7};
        assertEquals(code, start(client, account, profiles, pems, out));
        assertEquals(0, out[0]);
    }

    private static byte[] config(String name) {
        return TestNatives.dir().resolve(name).toString().getBytes(StandardCharsets.UTF_8);
    }

    /** An absolute path of exactly this length. */
    private static byte[] longConfig(int length) {
        byte[] start = config("x");
        byte[] path = Arrays.copyOf(start, length);
        Arrays.fill(path, start.length, length, (byte) 'x');
        return path;
    }

    private static int[] profiles(int count) {
        int[] profiles = new int[count];
        Arrays.fill(profiles, Profile.PIV_P256.bit);
        return profiles;
    }

    private static byte[][] pems(int count) {
        byte[][] pems = new byte[count][];
        for (int i = 0; i < count; i++) {
            pems[i] = ascii("synthetic-" + i);
        }
        return pems;
    }

    private static byte[] filled(int length) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) 'a');
        return bytes;
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
