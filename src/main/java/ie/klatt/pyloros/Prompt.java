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

    /**
     * Returns the reader host's DNS name verified during the TLS handshake.
     *
     * @return verified server DNS name
     */
    public String serverDns() {
        return serverDns;
    }

    /**
     * Returns the comparison code: eight Crockford Base32 characters as {@code XXXX-XXXX}.
     *
     * @return formatted comparison code
     */
    public String comparisonCode() {
        return comparisonCode;
    }

    /**
     * Returns the time left in the attempt when the prompt was read.
     *
     * @return remaining attempt duration
     */
    public Duration remaining() {
        return remaining;
    }

    @Override
    public String toString() {
        return "Prompt[" + serverDns + "]"; // keep the code out of logs
    }
}
