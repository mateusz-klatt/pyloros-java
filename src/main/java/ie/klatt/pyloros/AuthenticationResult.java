package ie.klatt.pyloros;

import java.util.Optional;
import java.util.OptionalInt;

/**
 * The possession-factor result of one attempt. It is not an authorization:
 * the application must still check session, operation, enrollment and
 * revocation, and consume the operation at most once.
 */
public final class AuthenticationResult {
    private final Outcome outcome;
    private final int keyIndex;
    private final Profile profile;
    private final boolean responseBeforeAck;

    private AuthenticationResult(Outcome outcome, int keyIndex, Profile profile,
                                 boolean responseBeforeAck) {
        this.outcome = outcome;
        this.keyIndex = keyIndex;
        this.profile = profile;
        this.responseBeforeAck = responseBeforeAck;
    }

    static AuthenticationResult failed(Outcome outcome) {
        if (outcome == Outcome.VERIFIED) {
            throw new IllegalArgumentException("use verified()");
        }
        return new AuthenticationResult(outcome, -1, null, false);
    }

    static AuthenticationResult verified(int keyIndex, Profile profile, boolean early) {
        return new AuthenticationResult(Outcome.VERIFIED, keyIndex, profile, early);
    }

    /**
     * Returns the terminal outcome of the attempt.
     *
     * @return the attempt outcome
     */
    public Outcome outcome() {
        return outcome;
    }

    /**
     * Returns whether the possession factor was verified.
     *
     * @return {@code true} if {@link #outcome()} is {@link Outcome#VERIFIED}
     */
    public boolean isVerified() {
        return outcome == Outcome.VERIFIED;
    }

    /**
     * Returns the zero-based index into the keys passed to the request, for {@link Outcome#VERIFIED} only.
     *
     * @return matching key index when verified, or empty otherwise
     */
    public OptionalInt keyIndex() {
        return isVerified() ? OptionalInt.of(keyIndex) : OptionalInt.empty();
    }

    /**
     * Returns the token profile that produced the verified proof.
     *
     * @return matching token profile when verified, or empty otherwise
     */
    public Optional<Profile> profile() {
        return Optional.ofNullable(profile);
    }

    /**
     * Returns whether a verified proof had arrived before the display ACK. Only
     * reachable with {@link AuthenticationRequest.Builder#allowResponseBeforeAck}.
     * A local observation about processing order, never proof of user intent.
     *
     * @return {@code true} if the verified proof arrived prior to display acknowledgement
     */
    public boolean responseBeforeAck() {
        return responseBeforeAck;
    }

    @Override
    public String toString() {
        return isVerified()
                ? "AuthenticationResult[VERIFIED key=" + keyIndex + " " + profile
                        + (responseBeforeAck ? " early" : "") + "]"
                : "AuthenticationResult[" + outcome + "]";
    }
}
