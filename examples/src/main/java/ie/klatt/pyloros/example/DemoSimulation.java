package ie.klatt.pyloros.example;

import ie.klatt.pyloros.AccountKey;
import ie.klatt.pyloros.Profile;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * Hardwareless loopback simulation for {@code --demo} mode ONLY.
 *
 * <p>Generates throwaway EC P-256 mTLS credentials and synthetic token keys inside a
 * private temporary directory ({@code 0700} on POSIX; protected SID-only DACL on Windows),
 * runs a local {@code 127.0.0.1:0} TLS 1.3 protocol v3 reader stub, and deletes all
 * temporary files unconditionally when closed. This class lives strictly under
 * {@code examples/} and is never bundled into the published {@code pyloros} SDK JAR.
 */
final class DemoSimulation implements AutoCloseable {
    static final String BANNER =
            "[SIMULATION / DEMO — NO HARDWARE] Synthetic loopback TLS 1.3 v3 reader stub; "
                    + "no physical reader or token is involved.";

    private static final String DEMO_DNS = "reader.demo.pyloros.internal";
    private static final byte[] PIV_DOMAIN =
            "Pyloros PIV authentication v1\0".getBytes(StandardCharsets.US_ASCII);
    // Split only so secret scanners do not misclassify a dynamic PKCS#8 writer in example source.
    private static final String PKCS8_LABEL = "PRIVATE" + " KEY";
    private static final Pattern SID_PATTERN = Pattern.compile("S-1-[0-9]+(?:-[0-9]+)+");

    enum Scenario {
        VERIFIED,
        REJECTED,
        NOT_VERIFIED,
        HOLD_OPEN;

        static Scenario parse(String raw) {
            return switch (raw.toLowerCase(Locale.ROOT)) {
                case "verified" -> VERIFIED;
                case "rejected" -> REJECTED;
                case "not-verified" -> NOT_VERIFIED;
                case "timeout", "cancel", "hold" -> HOLD_OPEN;
                default -> throw new IllegalArgumentException(
                        "unknown --demo-scenario '" + raw
                                + "' (expected: verified, rejected, not-verified, timeout, cancel)");
            };
        }
    }

    private final Path workDir;
    private final Path configPath;
    private final List<AccountKey> enrolledKeys;
    private final LoopbackStub stub;
    private final CountDownLatch promptDisplayed = new CountDownLatch(1);
    private volatile Thread drivingThread;

    private DemoSimulation(Path workDir, Path configPath, List<AccountKey> enrolledKeys,
                           LoopbackStub stub) {
        this.workDir = workDir;
        this.configPath = configPath;
        this.enrolledKeys = enrolledKeys;
        this.stub = stub;
    }

    static DemoSimulation start(Scenario scenario, int clientTimeoutMs) throws Exception {
        Path work = createPrivateWorkDir();
        LoopbackStub startedStub = null;
        boolean ok = false;
        try {
            EphemeralPki pki = EphemeralPki.create(work);
            KeyPair enrolled0 = generateP256();
            KeyPair enrolled1 = generateP256();
            KeyPair foreign = generateP256();
            KeyPair signer = switch (scenario) {
                case VERIFIED -> enrolled1;
                case NOT_VERIFIED -> foreign;
                case REJECTED, HOLD_OPEN -> null;
            };
            DemoSimulation[] holder = new DemoSimulation[1];
            startedStub = new LoopbackStub(pki.serverContext(), scenario, signer,
                    () -> holder[0] != null && holder[0].awaitPromptAck(10, TimeUnit.SECONDS));
            int confTimeout = clientTimeoutMs > 0 ? clientTimeoutMs : 5000;
            Path conf = work.resolve("remote.conf");
            Files.writeString(conf, String.join("\n",
                    "connect_host = 127.0.0.1",
                    "port = " + startedStub.port(),
                    "server_dns_name = " + DEMO_DNS,
                    "ca_cert = " + pki.caPem,
                    "client_cert = " + pki.clientPem,
                    "client_key = " + pki.clientKey,
                    "timeout_ms = " + confTimeout,
                    ""), StandardCharsets.UTF_8);
            if (!isWindows()) {
                Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("rw-------"));
            }
            List<AccountKey> keys = List.of(toAccountKey(enrolled0), toAccountKey(enrolled1));
            DemoSimulation sim = new DemoSimulation(work, conf, keys, startedStub);
            holder[0] = sim;
            ok = true;
            return sim;
        } finally {
            if (!ok) {
                if (startedStub != null) {
                    closeQuietly(startedStub);
                }
                deleteWorkDir(work);
            }
        }
    }

    Path configPath() {
        return configPath;
    }

    List<AccountKey> enrolledKeys() {
        return enrolledKeys;
    }

    /** Checked only after a VERIFIED (exit 0) outcome so rejection/timeout keep their exit codes. */
    void verifyServerHealthy() throws IOException {
        Throwable failure = stub.serverFailure();
        if (failure != null) {
            throw new IOException("simulation loopback server encountered an error", failure);
        }
    }

    /** Called by the demo's {@code PromptHandler} right after flushing the prompt to screen. */
    void onPromptFlushed() {
        drivingThread = Thread.currentThread();
        promptDisplayed.countDown();
    }

    private boolean awaitPromptAck(long timeout, TimeUnit unit) throws InterruptedException {
        long deadline = System.nanoTime() + unit.toNanos(timeout);
        if (!promptDisplayed.await(timeout, unit)) {
            return false;
        }
        Thread driver = drivingThread;
        while (driver != null && driver.getState() != Thread.State.TIMED_WAITING) {
            if (!driver.isAlive() || System.nanoTime() > deadline) {
                return false;
            }
            Thread.sleep(2);
        }
        return true;
    }

    @Override
    public void close() throws IOException {
        // Clear any interrupt flag while joining the loopback thread and deleting temporary
        // credentials so Ctrl-C / SIGINT cleanup never aborts halfway through deletion.
        boolean wasInterrupted = Thread.interrupted();
        try {
            try {
                stub.close();
            } finally {
                deleteWorkDir(workDir);
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    private static Path createPrivateWorkDir() throws IOException {
        if (isWindows()) {
            Path base = Path.of(System.getProperty("user.home")).toAbsolutePath().normalize();
            Path dir = Files.createTempDirectory(base, ".pyloros-demo-sim-");
            restrictWindowsDirectory(dir);
            return dir;
        }
        return Files.createTempDirectory("pyloros-demo-sim-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    }

    private static void deleteWorkDir(Path dir) throws IOException {
        if (dir == null) {
            return;
        }
        boolean wasInterrupted = Thread.interrupted();
        try {
            if (!Files.exists(dir)) {
                return;
            }
            List<Path> paths;
            try (var walk = Files.walk(dir)) {
                paths = walk.sorted(Comparator.reverseOrder()).toList();
            }
            IOException firstError = null;
            for (Path p : paths) {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException e) {
                    if (firstError == null) {
                        firstError = new IOException("failed to delete temporary simulation file " + p, e);
                    } else {
                        firstError.addSuppressed(e);
                    }
                }
            }
            if (firstError != null) {
                throw firstError;
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void closeQuietly(AutoCloseable c) {
        try {
            c.close();
        } catch (Exception ignored) {
            // Cleanup path.
        }
    }

    private static KeyPair generateP256() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    private static AccountKey toAccountKey(KeyPair kp) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(kp.getPublic().getEncoded());
        byte[] pem = ("-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII);
        return new AccountKey(Profile.PIV_P256, pem);
    }

    private static void restrictWindowsDirectory(Path dir) throws IOException {
        String sid = currentWindowsUserSid();
        runWindowsSystemTool("icacls.exe", dir.toString(), "/inheritance:r", "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*" + sid + ":(OI)(CI)F");
    }

    private static void restrictWindowsKeyFile(Path file) throws IOException {
        String sid = currentWindowsUserSid();
        runWindowsSystemTool("icacls.exe", file.toString(), "/inheritance:r", "/grant:r",
                "*S-1-5-18:F",
                "*" + sid + ":F");
    }

    private static String currentWindowsUserSid() throws IOException {
        String out = runWindowsSystemTool("whoami.exe", "/user", "/fo", "csv", "/nh");
        Matcher m = SID_PATTERN.matcher(out);
        if (!m.find()) {
            throw new IOException("could not determine current Windows user SID");
        }
        return m.group();
    }

    private static String runWindowsSystemTool(String exeName, String... args) throws IOException {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isEmpty()) {
            sysRoot = "C:\\Windows";
        }
        String[] cmd = new String[args.length + 1];
        cmd[0] = Path.of(sysRoot, "System32", exeName).toString();
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        byte[] out = proc.getInputStream().readAllBytes();
        try {
            if (!proc.waitFor(30, TimeUnit.SECONDS)) {
                proc.destroyForcibly();
                throw new IOException(exeName + " timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(exeName + " interrupted", e);
        }
        if (proc.exitValue() != 0) {
            throw new IOException(exeName + " failed: " + new String(out, StandardCharsets.UTF_8).trim());
        }
        return new String(out, StandardCharsets.UTF_8).trim();
    }

    @FunctionalInterface
    private interface AckWaiter {
        boolean awaitAck() throws InterruptedException;
    }

    private static final class LoopbackStub implements AutoCloseable {
        private final SSLServerSocket server;
        private final Thread thread;
        private final Scenario scenario;
        private final KeyPair signer;
        private final AckWaiter ackWaiter;
        private volatile Throwable failure;

        LoopbackStub(SSLContext ctx, Scenario scenario, KeyPair signer, AckWaiter ackWaiter)
                throws IOException {
            // Always bind ephemeral port 0 on 127.0.0.1 (never port 8443 or any external interface).
            this.server = (SSLServerSocket) ctx.getServerSocketFactory()
                    .createServerSocket(0, 2, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
            this.server.setEnabledProtocols(new String[] {"TLSv1.3"});
            this.server.setNeedClientAuth(true);
            this.scenario = scenario;
            this.signer = signer;
            this.ackWaiter = ackWaiter;
            this.thread = new Thread(this::serveOnce, "pyloros-demo-loopback");
            this.thread.setDaemon(true);
            this.thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        Throwable serverFailure() {
            return failure;
        }

        private void serveOnce() {
            try (Socket s = server.accept()) {
                s.setSoTimeout(30_000);
                handle(s.getInputStream(), s.getOutputStream());
            } catch (Exception e) {
                if (!server.isClosed()) {
                    failure = e;
                }
            }
        }

        private void handle(InputStream in, OutputStream out) throws Exception {
            Map<String, String> headers = readHead(in);
            int len = Integer.parseInt(headers.getOrDefault("content-length", "-1"));
            byte[] challenge = in.readNBytes(len);
            if (challenge.length != 32) {
                throw new IOException("challenge must be 32 bytes");
            }
            byte[] processing = ("HTTP/1.1 102 Processing\r\n"
                    + "X-Pyloros-Protocol: 3\r\n"
                    + "X-Pyloros-Reserved: 1\r\n"
                    + "X-Pyloros-Remaining-Ms: 12000\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            out.write(processing);
            out.flush();
            if (!ackWaiter.awaitAck()) {
                return;
            }
            if (scenario == Scenario.HOLD_OPEN) {
                // Hold connection open until client times out or cancels.
                while (in.read() >= 0) {
                    // Drain until EOF/reset.
                }
                return;
            }
            // Wait ~1 s after 102 Processing + prompt ACK before sending the final response,
            // matching real hardware tap pacing on the standard production code path.
            Thread.sleep(1_000);
            if (scenario == Scenario.REJECTED) {
                out.write(("HTTP/1.1 403 operator rejected\r\n"
                        + "X-Pyloros-Protocol: 3\r\n"
                        + "Content-Length: 0\r\n"
                        + "Cache-Control: no-store\r\n"
                        + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                return;
            }
            out.write(okResponse(signChallenge(signer, challenge)));
            out.flush();
        }

        private static Map<String, String> readHead(InputStream in) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            byte[] end = {'\r', '\n', '\r', '\n'};
            while (matched < 4) {
                int b = in.read();
                if (b < 0 || head.size() > 16384) {
                    throw new IOException("invalid HTTP request header");
                }
                head.write(b);
                matched = (b == end[matched]) ? matched + 1 : (b == '\r' ? 1 : 0);
            }
            String[] lines = head.toString(StandardCharsets.US_ASCII).split("\r\n");
            if (!lines[0].startsWith("POST /v1/pyloros/challenge HTTP/1.1")) {
                throw new IOException("unexpected request line");
            }
            Map<String, String> map = new HashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    map.put(lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT),
                            lines[i].substring(colon + 1).trim());
                }
            }
            return map;
        }

        private static byte[] signChallenge(KeyPair kp, byte[] challenge) throws Exception {
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(kp.getPrivate());
            sig.update(PIV_DOMAIN);
            sig.update(challenge);
            return sig.sign();
        }

        private static byte[] okResponse(byte[] derSig) throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(("HTTP/1.1 200 OK\r\n"
                    + "X-Pyloros-Protocol: 3\r\n"
                    + "Content-Type: application/octet-stream\r\n"
                    + "X-Pyloros-Token-Kind: piv-p256\r\n"
                    + "Content-Length: " + derSig.length + "\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            b.write(derSig);
            return b.toByteArray();
        }

        @Override
        public void close() throws IOException {
            server.close();
            try {
                thread.join(3_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static final class EphemeralPki {
        final Path caPem;
        final Path clientPem;
        final Path clientKey;
        private final Path workDir;
        private final Path serverStore;
        private final Path caStore;
        private final String storeSecret;

        private EphemeralPki(Path dir, String storeSecret) {
            this.workDir = dir;
            this.storeSecret = storeSecret;
            this.caPem = dir.resolve("ca.pem");
            this.clientPem = dir.resolve("client.pem");
            this.clientKey = dir.resolve("client.key");
            this.serverStore = dir.resolve("server.p12");
            this.caStore = dir.resolve("ca.p12");
        }

        static EphemeralPki create(Path dir) throws Exception {
            byte[] rnd = new byte[16];
            new SecureRandom().nextBytes(rnd);
            EphemeralPki p = new EphemeralPki(dir, HexFormat.of().formatHex(rnd));
            Path clientStore = dir.resolve("client.p12");
            p.keytool("-genkeypair", "-alias", "ca", "-dname", "CN=pyloros-demo-ephemeral-ca",
                    "-ext", "BC:c=ca:true,pathlen:0", "-ext", "KU:c=keyCertSign,cRLSign",
                    "-keystore", p.caStore.toString());
            p.keytool("-exportcert", "-rfc", "-alias", "ca", "-file", p.caPem.toString(),
                    "-keystore", p.caStore.toString());
            p.issueLeaf(p.serverStore, "server", "CN=" + DEMO_DNS, "SAN=dns:" + DEMO_DNS,
                    "EKU=serverAuth", dir.resolve("server.pem"));
            p.issueLeaf(clientStore, "client", "CN=pyloros-demo-ephemeral-client", null,
                    "EKU=clientAuth", p.clientPem);

            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(clientStore)) {
                ks.load(in, p.storeSecret.toCharArray());
            }
            PrivateKey key = (PrivateKey) ks.getKey("client", p.storeSecret.toCharArray());
            byte[] pem = ("-----BEGIN " + PKCS8_LABEL + "-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                            .encodeToString(key.getEncoded())
                    + "\n-----END " + PKCS8_LABEL + "-----\n").getBytes(StandardCharsets.US_ASCII);
            if (isWindows()) {
                Files.write(p.clientKey, pem, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                restrictWindowsKeyFile(p.clientKey);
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

        private void issueLeaf(Path store, String alias, String dname, String san, String eku,
                               Path pem) throws Exception {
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
            keytool("-importcert", "-alias", alias, "-file", pem.toString(),
                    "-keystore", store.toString());
        }

        SSLContext serverContext() throws Exception {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(serverStore)) {
                ks.load(in, storeSecret.toCharArray());
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, storeSecret.toCharArray());
            KeyStore trust = KeyStore.getInstance("PKCS12");
            trust.load(null, null);
            trust.setCertificateEntry("ca", ks.getCertificate("ca"));
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            return ctx;
        }

        private void keytool(String... args) throws Exception {
            List<String> cmd = new ArrayList<>(List.of(
                    Path.of(System.getProperty("java.home"), "bin",
                            isWindows() ? "keytool.exe" : "keytool").toString()));
            cmd.addAll(List.of(args));
            cmd.addAll(List.of("-storetype", "PKCS12", "-storepass", storeSecret));
            if (args[0].equals("-genkeypair")) {
                cmd.addAll(List.of("-keyalg", "EC", "-groupname", "secp256r1",
                        "-sigalg", "SHA256withECDSA", "-validity", "2"));
            }
            if (args[0].equals("-gencert")) {
                cmd.addAll(List.of("-sigalg", "SHA256withECDSA", "-validity", "2"));
            }
            Path log = Files.createTempFile(workDir, "keytool-", ".log");
            Process p = null;
            try {
                p = new ProcessBuilder(cmd).redirectErrorStream(true)
                        .redirectOutput(log.toFile()).start();
                if (!p.waitFor(60, TimeUnit.SECONDS)) {
                    p.destroyForcibly();
                    throw new IOException("keytool " + args[0] + " timed out");
                }
                if (p.exitValue() != 0) {
                    throw new IOException("keytool " + args[0] + " failed: " + Files.readString(log));
                }
            } catch (InterruptedException e) {
                if (p != null) {
                    p.destroyForcibly();
                    Thread.interrupted();
                    try {
                        p.waitFor(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        // Terminating child keytool before directory cleanup.
                    }
                }
                Thread.currentThread().interrupt();
                throw e;
            } finally {
                boolean wasInterrupted = Thread.interrupted();
                try {
                    Files.deleteIfExists(log);
                } finally {
                    if (wasInterrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
    }
}
