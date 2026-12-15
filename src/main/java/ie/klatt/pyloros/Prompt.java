package ie.klatt.pyloros;

import java.time.Duration;

/**
 * What to show the user before they present the token: the reader host's
 * DNS name, verified in the TLS handshake, and the comparison code derived
 * locally from the TLS session. Neither value comes from the proxy's text.
 */
public final class Prompt {
    private final String serverDns;
    private final String comparisonCode;
    private final Duration remaining;
    final long id;

    Prompt(String serverDns, String comparisonCode, Duration remaining, long id) {
        this.serverDns = serverDns;
        this.comparisonCode = comparisonCode;
        this.remaining = remaining;
        this.id = id;
    }

    public String serverDns() {
        return serverDns;
    }

    /** Eight Crockford Base32 characters as {@code XXXX-XXXX}. */
    public String comparisonCode() {
        return comparisonCode;
    }

    /** Time left in the attempt when the prompt was read. */
    public Duration remaining() {
        return remaining;
    }

    @Override
    public String toString() {
        return "Prompt[" + serverDns + "]"; // keep the code out of logs
    }
}
