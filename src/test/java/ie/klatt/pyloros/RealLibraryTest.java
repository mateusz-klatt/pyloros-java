package ie.klatt.pyloros;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The binding against the real libpyloros, over loopback mTLS 1.3 with protocol v3.
 * A JSSE stub plays the remote reader: it answers with 102, then 200, 403 or nothing,
 * and signs the challenge with synthetic P-256 keys in place of a PIV card. All CA,
 * certificate and key material is generated per run in a private directory under
 * target/ and deleted afterwards. No card, reader or network beyond 127.0.0.1.
 *
 * <p>Run with {@code mvn verify -Preal-lib -Dpyloros.nativeDir=DIR}, where DIR holds
 * the real libpyloros and a bridge built against it (see README).
 */
@Tag("real-lib")
class RealLibraryTest {
    private static final String DNS = "reader.java-e2e.internal";
    private static final byte[] PIV_DOMAIN =
            "Pyloros PIV authentication v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern CODE = Pattern.compile("[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}");
    private static final String STORE_PASSWORD = "synthetic-test-only";
    // Split only so secret scanners do not flag a PEM header in source that holds no key.
    // The key is generated per run and never stored in the repository. Do not use this
    // pattern to get a real secret past a scanner.
    private static final String PKCS8_LABEL = "PRIVATE" + " KEY";

    private static Path work;
    private static Stub stub;
    private static RemoteClient client;
    private static KeyPair key0;
    private static KeyPair key1;
    private static KeyPair foreign;

    @BeforeAll
    static void setUp() throws Exception {
        Path target = Files.createDirectories(Path.of("target").toAbsolutePath());
        // A fresh private directory per run (0700 on POSIX, protected DACL on Windows).
        if (TestNatives.windows()) {
            work = Files.createTempDirectory(target, "real-lib-it-");
            TestNatives.restrictWindowsDirectory(work);
        } else {
            work = Files.createTempDirectory(target, "real-lib-it-",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        Pki pki = Pki.create(work);
        key0 = p256();
        key1 = p256();
        foreign = p256();
        stub = new Stub(pki.serverContext());
        Path config = work.resolve("remote.conf");
        Files.writeString(config, String.join("\n",
                "connect_host = 127.0.0.1",
                "port = " + stub.port(),
                "server_dns_name = " + DNS,
                "ca_cert = " + pki.caPem,
                "client_cert = " + pki.clientPem,
                "client_key = " + pki.clientKey,
                "timeout_ms = 5000",
                ""));
        if (!TestNatives.windows()) {
            Files.setPosixFilePermissions(config, PosixFilePermissions.fromString("rw-------"));
        }
        TestNatives.load();
        client = RemoteClient.open(config);
    }

    @AfterAll
    static void tearDown() throws Exception {
        try {
            if (client != null) {
                client.close();
            }
        } finally {
            try {
                if (stub != null) {
                    stub.close();
                }
            } finally {
                deleteWorkDirectory();
            }
        }
    }

    /** Deletes only the directory this run created; any failure fails the class. */
    private static void deleteWorkDirectory() throws IOException {
        if (work == null) {
            return;
        }
        List<Path> paths;
        try (var walk = Files.walk(work)) {
            paths = walk.sorted(Comparator.reverseOrder()).toList();
        }
        IOException failure = null;
        for (Path p : paths) {
            try {
                Files.delete(p);
            } catch (IOException e) {
                if (failure == null) {
                    failure = new IOException("could not clean up " + work, e);
                } else {
                    failure.addSuppressed(e);
                }
            }
        }
        if (failure != null) {
            throw failure;
        }
    }

    private static KeyPair p256() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    private static AccountKey accountKey(KeyPair k) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(k.getPublic().getEncoded());
        return new AccountKey(Profile.PIV_P256, ("-----BEGIN PUBLIC KEY-----\n" + b64
                + "\n-----END PUBLIC KEY-----\n").getBytes(StandardCharsets.US_ASCII));
    }

    private static AuthenticationRequest.Builder request() {
        return AuthenticationRequest.builder().account("real-lib-it")
                .addKey(accountKey(key0)).addKey(accountKey(key1));
    }

    /** Runs one attempt; the handler records the prompt and releases the stub. */
    private static AuthenticationResult run(AuthenticationRequest req, Reply reply) throws Exception {
        Display shown = new Display();
        AtomicReference<Prompt> seen = new AtomicReference<>();
        stub.next(reply, shown);
        AuthenticationResult r = client.authenticate(req, p -> {
            seen.set(p);
            shown.displayed();
        });
        stub.awaitDone();
        Prompt p = seen.get();
        if (p != null) {
            assertEquals(DNS, p.serverDns());
            assertTrue(CODE.matcher(p.comparisonCode()).matches(), p.comparisonCode());
        }
        Map<String, String> h = stub.lastHeaders();
        assertEquals("3", h.get("x-pyloros-protocol"));
        assertEquals("piv-p256", h.get("x-pyloros-token-kinds"));
        return r;
    }

    @Test
    void verifiedWithTheSecondKeyAfterTheDisplayAck() throws Exception {
        AuthenticationResult r = run(request().build(), Reply.after(200, key1));
        assertEquals(Outcome.VERIFIED, r.outcome());
        assertEquals(1, r.keyIndex().getAsInt());
        assertEquals(Profile.PIV_P256, r.profile().orElseThrow());
        assertFalse(r.responseBeforeAck());
    }

    @Test
    void responseInTheSameReadAsThePromptIsEarlyByDefault() throws Exception {
        AuthenticationResult r = run(request().build(), Reply.together(key0));
        assertEquals(Outcome.EARLY_RESPONSE, r.outcome());
        assertFalse(r.isVerified());
    }

    @Test
    void responseInTheSameReadIsVerifiedWhenAllowed() throws Exception {
        AuthenticationResult r = run(request().allowResponseBeforeAck(true).build(), Reply.together(key0));
        assertEquals(Outcome.VERIFIED, r.outcome());
        assertEquals(0, r.keyIndex().getAsInt());
        assertTrue(r.responseBeforeAck());
    }

    @Test
    void operatorRejectionIsRejected() throws Exception {
        assertEquals(Outcome.REJECTED, run(request().build(), Reply.after(403, null)).outcome());
    }

    @Test
    void signatureByAnUnregisteredKeyIsNotVerified() throws Exception {
        assertEquals(Outcome.NOT_VERIFIED, run(request().build(), Reply.after(200, foreign)).outcome());
    }

    @Test
    void interruptAfterTheDisplayCancels() throws Exception {
        Display shown = new Display();
        stub.next(Reply.holdOpen(), shown);
        AtomicReference<AuthenticationResult> result = new AtomicReference<>();
        Thread t = new Thread(() -> result.set(client.authenticate(request().build(), p -> shown.displayed())));
        t.start();
        try {
            // Only the stub observes the driver's short sleep. Interrupting before the
            // stub sees it would make a successful cancellation look like a lost ACK.
            assertTrue(shown.readyToCancel.await(10, TimeUnit.SECONDS), "stub observed the display ACK");
        } finally {
            t.interrupt();
            t.join(TimeUnit.SECONDS.toMillis(10));
        }
        assertFalse(t.isAlive(), "attempt ended");
        stub.awaitDone();
        assertEquals(Outcome.CANCELLED, result.get().outcome());
    }

    /**
     * Tells the stub when the binding has acknowledged the prompt. The ACK is local to the
     * client, so the stub cannot see it on the wire. After the handler returns, the
     * driving thread acknowledges, polls once, and only then sleeps. A driving thread
     * seen in TIMED_WAITING after the display has therefore sent its ACK (Attempt.loop).
     */
    static final class Display {
        private final CountDownLatch shown = new CountDownLatch(1);
        private final CountDownLatch readyToCancel = new CountDownLatch(1);
        private volatile Thread driver;

        void displayed() {
            driver = Thread.currentThread();
            shown.countDown();
        }

        boolean awaitAck(long timeout, TimeUnit unit) throws InterruptedException {
            long deadline = System.nanoTime() + unit.toNanos(timeout);
            if (!shown.await(timeout, unit)) {
                return false;
            }
            while (driver.getState() != Thread.State.TIMED_WAITING) {
                if (!driver.isAlive() || System.nanoTime() > deadline) {
                    return false;
                }
                Thread.sleep(1);
            }
            return true;
        }
    }

    /** What the stub sends after the request. */
    record Reply(int status, KeyPair signer, boolean together, boolean hold) {
        static Reply after(int status, KeyPair signer) {
            return new Reply(status, signer, false, false);
        }

        static Reply together(KeyPair signer) {
            return new Reply(200, signer, true, false);
        }

        static Reply holdOpen() {
            return new Reply(0, null, false, true);
        }
    }

    /** A one-connection-at-a-time TLS 1.3 server that speaks just enough protocol v3. */
    static final class Stub implements AutoCloseable {
        private final SSLServerSocket server;
        private final Thread thread;
        private volatile Reply reply;
        private volatile Display shown;
        private volatile CountDownLatch done = new CountDownLatch(0);
        private volatile Map<String, String> headers = Map.of();
        private volatile Throwable failure;
        private volatile boolean awaitingCancelClose;

        Stub(SSLContext ctx) throws IOException {
            server = (SSLServerSocket) ctx.getServerSocketFactory()
                    .createServerSocket(0, 4, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
            server.setEnabledProtocols(new String[] {"TLSv1.3"});
            server.setNeedClientAuth(true);
            thread = new Thread(this::serve, "pyloros-stub");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        void next(Reply r, Display displayed) {
            reply = r;
            shown = displayed;
            failure = null;
            awaitingCancelClose = false;
            done = new CountDownLatch(1);
        }

        void awaitDone() throws Exception {
            assertTrue(done.await(15, TimeUnit.SECONDS), "stub finished");
            if (failure != null) {
                throw new AssertionError("stub failed", failure);
            }
        }

        Map<String, String> lastHeaders() {
            return headers;
        }

        private void serve() {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    s.setSoTimeout(15_000);
                    handle(s.getInputStream(), s.getOutputStream());
                } catch (IOException e) {
                    if (!server.isClosed() && !awaitingCancelClose) {
                        failure = e;
                    }
                } catch (Exception e) {
                    failure = e;
                } finally {
                    done.countDown();
                }
            }
        }

        private void handle(InputStream in, OutputStream out) throws Exception {
            Map<String, String> h = readHead(in);
            headers = h;
            byte[] challenge = in.readNBytes(Integer.parseInt(h.getOrDefault("content-length", "-1")));
            if (challenge.length != 32) {
                throw new IOException("challenge must be 32 bytes");
            }
            Reply r = reply;
            byte[] processing = ("HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 3\r\n"
                    + "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 10000\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            if (r.together()) {
                ByteArrayOutputStream both = new ByteArrayOutputStream();
                both.write(processing);
                both.write(ok(sign(r.signer(), challenge)));
                out.write(both.toByteArray());
                out.flush();
                return;
            }
            out.write(processing);
            out.flush();
            if (!shown.awaitAck(10, TimeUnit.SECONDS)) {
                throw new IOException("prompt was not shown and acknowledged");
            }
            if (r.hold()) {
                // Wait for the client to give up and close; it cancels after the display.
                // On Windows Winsock, cancelling an active TLS socket can send TCP RST
                // (WSAECONNRESET) during read or SSLSocket.close().
                awaitingCancelClose = true;
                shown.readyToCancel.countDown();
                try {
                    while (in.read() >= 0) {
                        // Drain until EOF or reset.
                    }
                } catch (IOException expectedOnCancel) {
                    // Expected when the cancelled client resets the loopback socket.
                }
                return;
            }
            out.write(r.status() == 200 ? ok(sign(r.signer(), challenge))
                    : ("HTTP/1.1 403 operator rejected\r\nX-Pyloros-Protocol: 3\r\nContent-Length: 0\r\n"
                            + "Cache-Control: no-store\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        private static Map<String, String> readHead(InputStream in) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            byte[] end = {'\r', '\n', '\r', '\n'};
            while (matched < 4) {
                int b = in.read();
                if (b < 0 || head.size() > 16384) {
                    throw new IOException("bad request head");
                }
                head.write(b);
                matched = b == end[matched] ? matched + 1 : (b == '\r' ? 1 : 0);
            }
            String[] lines = head.toString(StandardCharsets.US_ASCII).split("\r\n");
            if (!lines[0].startsWith("POST /v1/pyloros/challenge HTTP/1.1")) {
                throw new IOException("unexpected request line");
            }
            Map<String, String> h = new HashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int c = lines[i].indexOf(':');
                if (c > 0) {
                    h.put(lines[i].substring(0, c).trim().toLowerCase(Locale.ROOT), lines[i].substring(c + 1).trim());
                }
            }
            return h;
        }

        private static byte[] sign(KeyPair k, byte[] challenge) throws Exception {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(k.getPrivate());
            s.update(PIV_DOMAIN);
            s.update(challenge);
            return s.sign();
        }

        private static byte[] ok(byte[] der) throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 3\r\nContent-Type: application/octet-stream\r\n"
                    + "X-Pyloros-Token-Kind: piv-p256\r\nContent-Length: " + der.length
                    + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            b.write(der);
            return b.toByteArray();
        }

        @Override
        public void close() throws IOException {
            server.close();
            try {
                thread.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** A throwaway CA, a server and a client certificate, made with the JDK's keytool. */
    static final class Pki {
        final Path caPem;
        final Path clientPem;
        final Path clientKey;
        private final Path serverStore;
        private final Path caStore;

        private Pki(Path dir) {
            caPem = dir.resolve("ca.pem");
            clientPem = dir.resolve("client.pem");
            clientKey = dir.resolve("client.key");
            serverStore = dir.resolve("server.p12");
            caStore = dir.resolve("ca.p12");
        }

        static Pki create(Path dir) throws Exception {
            Pki p = new Pki(dir);
            Path clientStore = dir.resolve("client.p12");
            keytool("-genkeypair", "-alias", "ca", "-dname", "CN=pyloros-java-test-ca",
                    "-ext", "BC:c=ca:true,pathlen:0", "-ext", "KU:c=keyCertSign,cRLSign",
                    "-keystore", p.caStore.toString());
            keytool("-exportcert", "-rfc", "-alias", "ca", "-file", p.caPem.toString(),
                    "-keystore", p.caStore.toString());
            p.leaf(p.serverStore, "server", "CN=" + DNS, "SAN=dns:" + DNS, "EKU=serverAuth",
                    dir.resolve("server.pem"));
            p.leaf(clientStore, "client", "CN=pyloros-java-test-client", null, "EKU=clientAuth", p.clientPem);
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(clientStore)) {
                ks.load(in, STORE_PASSWORD.toCharArray());
            }
            PrivateKey k = (PrivateKey) ks.getKey("client", STORE_PASSWORD.toCharArray());
            // PKCS#8 PEM of the throwaway client key, written only to the 0600 file.
            byte[] pem = ("-----BEGIN " + PKCS8_LABEL + "-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(k.getEncoded())
                    + "\n-----END " + PKCS8_LABEL + "-----\n").getBytes(StandardCharsets.US_ASCII);
            // Private key restricted to owner only (0600 on POSIX; protected user+SYSTEM DACL on Windows).
            if (TestNatives.windows()) {
                Files.write(p.clientKey, pem, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                TestNatives.restrictWindowsKeyFile(p.clientKey);
            } else {
                try (var ch = Files.newByteChannel(p.clientKey,
                        Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
                    ByteBuffer buf = ByteBuffer.wrap(pem);
                    while (buf.hasRemaining()) {
                        ch.write(buf);
                    }
                }
            }
            return p;
        }

        private void leaf(Path store, String alias, String dname, String san, String eku, Path pem)
                throws Exception {
            Path csr = store.resolveSibling(alias + ".csr");
            keytool("-genkeypair", "-alias", alias, "-dname", dname, "-keystore", store.toString());
            keytool("-certreq", "-alias", alias, "-file", csr.toString(), "-keystore", store.toString());
            List<String> gen = new ArrayList<>(List.of("-gencert", "-rfc", "-alias", "ca",
                    "-infile", csr.toString(), "-outfile", pem.toString(), "-ext", eku,
                    "-ext", "KU:c=digitalSignature", "-keystore", caStore.toString()));
            if (san != null) {
                gen.addAll(List.of("-ext", san));
            }
            keytool(gen.toArray(String[]::new));
            keytool("-importcert", "-noprompt", "-alias", "ca", "-file", caPem.toString(),
                    "-keystore", store.toString());
            keytool("-importcert", "-alias", alias, "-file", pem.toString(), "-keystore", store.toString());
        }

        SSLContext serverContext() throws Exception {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(serverStore)) {
                ks.load(in, STORE_PASSWORD.toCharArray());
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, STORE_PASSWORD.toCharArray());
            KeyStore trust = KeyStore.getInstance("PKCS12");
            trust.load(null, null);
            trust.setCertificateEntry("ca", ks.getCertificate("ca"));
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            return ctx;
        }

        private static void keytool(String... args) throws Exception {
            List<String> cmd = new ArrayList<>(List.of(
                    Path.of(System.getProperty("java.home"), "bin",
                            TestNatives.windows() ? "keytool.exe" : "keytool").toString()));
            cmd.addAll(List.of(args));
            cmd.addAll(List.of("-storetype", "PKCS12", "-storepass", STORE_PASSWORD));
            if (args[0].equals("-genkeypair")) {
                cmd.addAll(List.of("-keyalg", "EC", "-groupname", "secp256r1",
                        "-sigalg", "SHA256withECDSA", "-validity", "2"));
            }
            if (args[0].equals("-gencert")) {
                cmd.addAll(List.of("-sigalg", "SHA256withECDSA", "-validity", "2"));
            }
            // Output goes to a file, so a hung keytool cannot block a pipe read past the timeout.
            Path log = Files.createTempFile(work, "keytool-", ".log");
            try {
                Process p = new ProcessBuilder(cmd).redirectErrorStream(true)
                        .redirectOutput(log.toFile()).start();
                if (!p.waitFor(60, TimeUnit.SECONDS)) {
                    p.destroyForcibly();
                    throw new IOException("keytool " + args[0] + " timed out");
                }
                if (p.exitValue() != 0) {
                    throw new IOException("keytool " + args[0] + " failed: " + Files.readString(log));
                }
            } finally {
                Files.deleteIfExists(log);
            }
        }
    }
}
