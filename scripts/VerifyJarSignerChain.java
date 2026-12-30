import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSigner;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Set;
import java.util.jar.JarFile;

class VerifyJarSignerChain {
    public static void main(String[] args) throws Exception {
        var factory = CertificateFactory.getInstance("X.509");
        X509Certificate root;
        try (var input = Files.newInputStream(Path.of(args[0]))) {
            root = (X509Certificate) factory.generateCertificate(input);
        }
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        var validator = CertPathValidator.getInstance("PKIX");
        for (int i = 1; i < args.length; i++) {
            var signer = readSigner(args[i]);
            var timestamp = signer.getTimestamp();
            parameters.setDate(timestamp == null ? null : timestamp.getTimestamp());
            validator.validate(signer.getSignerCertPath(), parameters);
            if (timestamp != null) {
                validator.validate(timestamp.getSignerCertPath(), parameters);
            }
        }
    }

    // The strict jarsigner check covers all entries and the timestamp. This
    // check takes the embedded signer path from a verified entry and uses only
    // the supplied trust anchor, even when the JDK also trusts other roots.
    private static CodeSigner readSigner(String file) throws Exception {
        try (var jar = new JarFile(file, true)) {
            var entries = jar.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                try (var input = jar.getInputStream(entry)) {
                    input.transferTo(OutputStream.nullOutputStream());
                }
                var signers = entry.getCodeSigners();
                if (signers != null && signers.length == 1) {
                    return signers[0];
                }
            }
        }
        throw new IllegalArgumentException("Expected a signed entry in " + file);
    }
}
