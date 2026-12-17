package ie.klatt.pyloros;

import java.util.EnumSet;
import java.util.Set;

/**
 * Token profiles. {@link #PIV_P256} is the default. Both EMV profiles need an
 * explicit opt-in, and the application must check the account password before
 * starting the attempt and keep a persistent failed-attempt lockout per account.
 */
public enum Profile {
    /** NIST PIV P-256 hardware token profile. */
    PIV_P256(1),
    /** Mastercard EMV CDA contactless profile. */
    MASTERCARD_CDA(2),
    /** Visa EMV fDDA contactless profile. */
    VISA_FDDA(4);

    final int bit;

    Profile(int bit) {
        this.bit = bit;
    }

    static int mask(Set<Profile> profiles) {
        int m = 0;
        for (Profile p : profiles) {
            m |= p.bit;
        }
        return m;
    }

    static Profile fromBit(int bit) {
        for (Profile p : values()) {
            if (p.bit == bit) {
                return p;
            }
        }
        return null;
    }

    /**
     * Returns the profiles allowed when the application does not choose any.
     *
     * @return mutable set containing {@link #PIV_P256}
     */
    public static Set<Profile> defaults() {
        return EnumSet.of(PIV_P256);
    }
}
