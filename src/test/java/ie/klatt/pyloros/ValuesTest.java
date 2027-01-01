package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Value types and input validation; no native library needed. */
class ValuesTest {
    private static final byte[] PEM = "pem".getBytes(StandardCharsets.US_ASCII);

    private static AuthenticationRequest.Builder base() {
        return AuthenticationRequest.builder().account("acct").addKey(new AccountKey(Profile.PIV_P256, PEM));
    }

    @Test
    void accountKeyValidatesCopiesAndHidesMaterial() {
        assertThrows(IllegalArgumentException.class, () -> new AccountKey(Profile.PIV_P256, new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> new AccountKey(Profile.PIV_P256, new byte[16385]));
        byte[] pem = PEM.clone();
        AccountKey k = new AccountKey(Profile.PIV_P256, pem);
        pem[0] = 'X';
        assertEquals(new AccountKey(Profile.PIV_P256, PEM), k, "input copied");
        assertEquals(new AccountKey(Profile.PIV_P256, PEM).hashCode(), k.hashCode());
        assertNotEquals(new AccountKey(Profile.VISA_FDDA, PEM), k);
        assertNotEquals(new AccountKey(Profile.PIV_P256, "other".getBytes(StandardCharsets.US_ASCII)), k);
        assertNotEquals(k, new Object(), "a key must reject unrelated objects");
        assertEquals("AccountKey[PIV_P256]", k.toString());
        assertEquals(Profile.PIV_P256, k.profile());
    }

    @Test
    void accountMustBeShortValidUtf8WithoutNul() {
        assertThrows(IllegalArgumentException.class, () -> AuthenticationRequest.builder().account("a\0b"));
        assertThrows(IllegalArgumentException.class, () -> AuthenticationRequest.builder().account("\uD800"));
        assertThrows(IllegalArgumentException.class, () -> AuthenticationRequest.builder().account(""));
        assertThrows(IllegalArgumentException.class, () -> AuthenticationRequest.builder().account("x".repeat(257)));
        AuthenticationRequest.builder().account("ż".repeat(128)); // 256 bytes is allowed
    }

    @Test
    void builderChecksKeysProfilesAndTimeout() {
        assertThrows(IllegalStateException.class,
                () -> AuthenticationRequest.builder().addKey(new AccountKey(Profile.PIV_P256, PEM)).build());
        assertThrows(IllegalStateException.class, () -> AuthenticationRequest.builder().account("a").build());
        AuthenticationRequest.Builder many = AuthenticationRequest.builder().account("a");
        for (int i = 0; i < 17; i++) {
            many.addKey(new AccountKey(Profile.PIV_P256, ("k" + i).getBytes(StandardCharsets.US_ASCII)));
        }
        assertThrows(IllegalStateException.class, many::build);
        assertThrows(IllegalStateException.class, () -> base().addKey(new AccountKey(Profile.PIV_P256, PEM)).build());
        assertThrows(IllegalArgumentException.class, () -> base().allowedProfiles(Collections.emptySet()));
        assertThrows(IllegalArgumentException.class, () -> base().timeout(Duration.ofMillis(99)));
        assertThrows(IllegalArgumentException.class, () -> base().timeout(Duration.ofMillis(60001)));
        AuthenticationRequest r = base().timeout(Duration.ofMillis(100)).timeout(Duration.ofSeconds(60))
                .timeout(Duration.ZERO).build();
        assertEquals(0, r.timeoutMs);
        assertEquals(EnumSet.of(Profile.PIV_P256), r.allowedProfiles());
        AuthenticationRequest replaced = base().keys(List.of(new AccountKey(Profile.VISA_FDDA, PEM)))
                .allowedProfiles(EnumSet.of(Profile.VISA_FDDA)).build();
        assertEquals(1, replaced.keys().size());
        assertEquals(Profile.VISA_FDDA, replaced.keys().get(0).profile());
        assertThrows(UnsupportedOperationException.class, () -> replaced.keys().clear());
    }

    @Test
    void lookupsFailClosedOnUnknownValues() {
        assertNull(Profile.fromBit(8));
        assertEquals(Profile.VISA_FDDA, Profile.fromBit(4));
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of(-99));
        assertEquals(ErrorCode.POLICY, ErrorCode.of(-13));
        assertNull(Outcome.terminal(2));
        assertNull(Outcome.terminal(117));
        assertEquals(Outcome.PROFILE_DENIED, Outcome.terminal(116));
        assertEquals("op: UNKNOWN", PylorosException.of(-99, "op").getMessage());
    }

    @Test
    void resultsAndPromptsDescribeThemselvesWithoutSecrets() {
        assertThrows(IllegalArgumentException.class, () -> AuthenticationResult.failed(Outcome.VERIFIED));
        AuthenticationResult no = AuthenticationResult.failed(Outcome.TIMEOUT);
        assertFalse(no.isVerified());
        assertTrue(no.keyIndex().isEmpty());
        assertTrue(no.profile().isEmpty());
        assertEquals("AuthenticationResult[TIMEOUT]", no.toString());
        assertEquals("AuthenticationResult[VERIFIED key=2 VISA_FDDA early]",
                AuthenticationResult.verified(2, Profile.VISA_FDDA, true).toString());
        assertEquals("AuthenticationResult[VERIFIED key=0 PIV_P256]",
                AuthenticationResult.verified(0, Profile.PIV_P256, false).toString());
        Prompt p = new Prompt("host.example.test", "7K3M-Q9TZ", Duration.ofMillis(1234), 7);
        assertEquals(Duration.ofMillis(1234), p.remaining());
        assertEquals("Prompt[host.example.test]", p.toString());
    }

    @Test
    void acceptsEveryMinorVersionOfAbiOneOnly() {
        NativeLibraries.requireAbi(0x00010000);
        NativeLibraries.requireAbi(0x00010007);
        for (int version : new int[] {0, 5, 0x00020000, -1}) {
            assertThrows(UnsatisfiedLinkError.class, () -> NativeLibraries.requireAbi(version));
        }
    }

    @Test
    void nativeHandleRejectsInvalidTokens() {
        assertThrows(IllegalArgumentException.class, () -> new NativeHandle(0, false));
        assertThrows(IllegalArgumentException.class, () -> new NativeHandle(-5, true));
    }
}
