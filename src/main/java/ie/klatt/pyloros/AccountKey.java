package ie.klatt.pyloros;

import java.util.Arrays;
import java.util.Objects;

/** One trusted public key from the application's registry. The PEM is copied. */
public final class AccountKey {
    private final Profile profile;
    private final byte[] publicKeyPem;

    /**
     * Creates a trusted account public key entry.
     *
     * @param profile      token profile associated with the key
     * @param publicKeyPem PEM-encoded public key bytes (1..16384 bytes; defensively copied)
     */
    public AccountKey(Profile profile, byte[] publicKeyPem) {
        this.profile = Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(publicKeyPem, "publicKeyPem");
        if (publicKeyPem.length == 0 || publicKeyPem.length > 16384) {
            throw new IllegalArgumentException("public key PEM must be 1..16384 bytes");
        }
        this.publicKeyPem = publicKeyPem.clone();
    }

    /**
     * Returns the token profile associated with this key.
     *
     * @return the token profile
     */
    public Profile profile() {
        return profile;
    }

    byte[] pem() {
        return publicKeyPem;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof AccountKey k && k.profile == profile
                && Arrays.equals(k.publicKeyPem, publicKeyPem);
    }

    @Override
    public int hashCode() {
        return 31 * profile.hashCode() + Arrays.hashCode(publicKeyPem);
    }

    @Override
    public String toString() {
        return "AccountKey[" + profile + "]"; // never print key material
    }
}
