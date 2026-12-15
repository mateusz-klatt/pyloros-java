package ie.klatt.pyloros;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * One attempt's inputs: an opaque local account reference, a snapshot of the
 * account's trusted keys in registry order, the allowed profiles and an
 * optional timeout. The account reference stays in this process; prefer a
 * per-session pseudonym.
 */
public final class AuthenticationRequest {
    static final long DEFAULT_HARD_LIMIT_NANOS = Duration.ofSeconds(75).toNanos();
    final byte[] account;
    final List<AccountKey> keys;
    final Set<Profile> allowedProfiles;
    final int timeoutMs;
    final boolean allowResponseBeforeAck;
    /** Managed safety net beyond the 60 s native maximum. */
    final long hardLimitNanos;

    private AuthenticationRequest(Builder b) {
        this.account = b.account.clone();
        this.keys = Collections.unmodifiableList(new ArrayList<>(b.keys));
        this.allowedProfiles = Collections.unmodifiableSet(EnumSet.copyOf(b.allowedProfiles));
        this.timeoutMs = b.timeoutMs;
        this.hardLimitNanos = b.hardLimitNanos;
        this.allowResponseBeforeAck = b.allowResponseBeforeAck;
    }

    public static Builder builder() {
        return new Builder();
    }

    public List<AccountKey> keys() {
        return keys;
    }

    public Set<Profile> allowedProfiles() {
        return allowedProfiles;
    }

    public static final class Builder {
        private byte[] account;
        private final List<AccountKey> keys = new ArrayList<>();
        private Set<Profile> allowedProfiles = Profile.defaults();
        private int timeoutMs;
        private boolean allowResponseBeforeAck;
        private long hardLimitNanos = DEFAULT_HARD_LIMIT_NANOS;

        private Builder() {}

        /** Test hook: shortens the managed limit for this one request only. */
        Builder hardLimitForTest(Duration limit) {
            this.hardLimitNanos = limit.toNanos();
            return this;
        }

        /** 1..256 bytes of UTF-8 without NUL. */
        public Builder account(String account) {
            Objects.requireNonNull(account, "account");
            if (account.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("account must not contain NUL");
            }
            byte[] utf8 = account.getBytes(StandardCharsets.UTF_8);
            if (!new String(utf8, StandardCharsets.UTF_8).equals(account)) {
                throw new IllegalArgumentException("account is not valid Unicode");
            }
            if (utf8.length == 0 || utf8.length > 256) {
                throw new IllegalArgumentException("account must be 1..256 UTF-8 bytes");
            }
            this.account = utf8;
            return this;
        }

        public Builder addKey(AccountKey key) {
            keys.add(Objects.requireNonNull(key, "key"));
            return this;
        }

        public Builder keys(List<AccountKey> keys) {
            this.keys.clear();
            keys.forEach(this::addKey);
            return this;
        }

        /** Defaults to {@link Profile#PIV_P256} only. */
        public Builder allowedProfiles(Set<Profile> profiles) {
            Objects.requireNonNull(profiles, "profiles");
            if (profiles.isEmpty()) {
                throw new IllegalArgumentException("allow at least one profile");
            }
            this.allowedProfiles = EnumSet.copyOf(profiles);
            return this;
        }

        /** {@link Duration#ZERO} uses the client configuration; otherwise 100 ms..60 s. */
        public Builder timeout(Duration timeout) {
            Objects.requireNonNull(timeout, "timeout");
            long ms = timeout.toMillis();
            if (!timeout.isZero() && (ms < 100 || ms > 60000)) {
                throw new IllegalArgumentException("timeout must be zero or 100 ms..60 s");
            }
            this.timeoutMs = (int) ms;
            return this;
        }

        /**
         * Accept a verified proof that arrived before the display ACK. Off by
         * default: such a result is reported as {@link Outcome#EARLY_RESPONSE}.
         * An absent, wrong or expired ACK can never be overridden.
         */
        public Builder allowResponseBeforeAck(boolean allow) {
            this.allowResponseBeforeAck = allow;
            return this;
        }

        public AuthenticationRequest build() {
            if (account == null) {
                throw new IllegalStateException("account is required");
            }
            if (keys.isEmpty() || keys.size() > 16) {
                throw new IllegalStateException("1..16 keys are required");
            }
            if (keys.stream().distinct().count() != keys.size()) {
                throw new IllegalStateException("duplicate key");
            }
            boolean eligible = keys.stream().anyMatch(k -> allowedProfiles.contains(k.profile()));
            if (!eligible) {
                throw new IllegalStateException("no key matches the allowed profiles");
            }
            return new AuthenticationRequest(this);
        }
    }
}
