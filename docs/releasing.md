# Releasing `pyloros-java` to Maven Central

Releases use the `release` Maven profile in `pom.xml` together with the manual
`.github/workflows/release.yml` workflow (`workflow_dispatch`). Default CI
(`mvn verify` / `./run-tests.sh`) does not activate signing or Central Portal
deployment.

## Choose a run

| dry_run | reader_only | What runs | Protected environment |
|---|---|---|---|
| true | either | Loopback approval checks, disposable JAR and GPG signing and an artifact bundle | None |
| false | true | Loopback checks followed by one live token attempt, including for a SNAPSHOT | `hardware-test` |
| false | false | Code signing of the bridges and JARs, then live token approval before GPG signing and Central upload | `release`, then `maven-central` |

Both switches default to true. Use Actions → Release Maven Central → Run workflow.
For a protected review rehearsal on `master`, also select `review_dry_run`.
After signing the simulated bundle, the run waits for a real `maven-central`
environment review. This job only records the review, with no checkout,
credential access, physical token or upload. Live runs ignore this switch.
Run live checks from protected `master` and select the same commit in `ref`.
The workflow rejects other revisions before requesting an environment.
The simulation runs the packaged SDK, JNI and a pinned build of libpyloros
against a temporary TLS 1.3 reader. It checks refusal paths as well as a valid
PIV signature. A simulation result cannot authorize publication.

## Native libraries

Each release has five `natives-<platform>` JARs with libpyloros and the JNI bridge:
Linux and macOS for x86_64 and aarch64, and Windows for x86_64. The macOS files need
macOS 15 or newer on both architectures.

- **libpyloros** comes from the core release whose archive digests are in
  `native/core-release.sha256`. It is already signed and is never rebuilt here.
  To use another core release, verify it first, then replace the five lines in a
  reviewed pull request.
- **The bridge** is built from this repository on each platform, without secrets
  (`natives.yml`). A live release then signs the macOS and Windows bridges in the
  `release` environment. Other jobs check the signatures and run the tests with
  the signed files. A dry run packages the unsigned bridges and publishes nothing.
- The publishing job accepts a bridge only with the digest that its build or
  signing job reported. It does this before it asks for the physical token.
- Linux has no platform signature. The digests in the main JAR and the GPG
  signatures cover the Linux files.

The two bridge jobs can be approved together. A third review in `release`
covers the eight JARs after the signed bridges pass their platform tests.
Do not start a live release while a release of pyloros or pyloros-dotnet is
signing: all of them use one Certum account.

If a later step fails, use **Re-run failed jobs** within three days, while the
signed bridges are still stored. Nothing is signed again then. **Re-run all jobs**
builds and signs new bridges.

## Physical approval

Configure each live environment separately. Restrict it to the `master`
branch, require an owner review and disable administrator bypass. Use a separate
short-lived mTLS client per environment and a distinct proxy allowlist alias.
Never upload the CA signing key or the proxy's private key.

| Environment setting | Value |
|---|---|
| Secrets `PYLOROS_CA_CERT_PEM`, `PYLOROS_CLIENT_CERT_PEM`, `PYLOROS_CLIENT_KEY_PEM` | PEM trust anchor, enrolled client certificate and matching private key |
| Secret `PYLOROS_PIV_PUBLIC_KEY_PEM` | Trusted operator key for the default `token_profile=piv-p256` |
| Optional secret `PYLOROS_MASTERCARD_PUBLIC_KEY_PEM` | Single enrolled card key for `token_profile=mastercard-cda` |
| Optional secret `PYLOROS_MASTERCARD_PUBLIC_KEYS_PEM` | Enrolled Mastercard CDA card keys, required for `token_profile=emv` |
| Optional secret `PYLOROS_VISA_PUBLIC_KEYS_PEM` | Enrolled Visa fDDA card keys, required for `token_profile=emv` |
| Secret `PYLOROS_SERVER_DNS` | Proxy certificate DNS SAN |
| Optional variable `PYLOROS_PORT` | Port for the Host header (default 8443) |
| Optional secret `PYLOROS_TUNNEL_HOST` | Cloudflare Tunnel TCP hostname. Otherwise the runner connects directly to the configured server. |
| Optional secrets `TUNNEL_SERVICE_TOKEN_ID`, `TUNNEL_SERVICE_TOKEN_SECRET` | Cloudflare Access service token. Set both when the route has an Access application, or neither on a raw TCP route. A partial pair is rejected. |

For PIV-only releases leave all three card secrets unset. To accept any one of
your enrolled cards, select `emv` explicitly for that run. Each plural secret
must contain at least one RSA SubjectPublicKeyInfo public key from a trusted
card enrollment. Include each complete `-----BEGIN PUBLIC KEY-----` through
`-----END PUBLIC KEY-----` block with a single LF or CRLF between blocks.
Use card keys only. Keep CA keys, certificates, private keys, card numbers and
other identifying information out of these bundles. The gate rejects malformed
keys, duplicate keys within or across networks, and totals above 16 keys.

The `emv` mode uses only the two plural secrets. It checks the returned key
index and profile against the exact registry sent to the verifier. A PIV
proof cannot approve this mode. Neither of the single-key modes reads the
bundles. Test the registry in `hardware-test` using `reader_only=true`
and `dry_run=false` before updating `maven-central`. Remove lost or revoked
keys from each environment, including any matching single-key secret.

Pyloros still enforces mTLS, the configured server identity, the client certificate
allowlist and a verified token proof on every route. The reader check never
changes Cloudflare policy or retries a failed Access login without credentials.
Without an Access application, anyone who knows the hostname can reach the proxy's
TLS endpoint before authentication and occupy its connection slots. That can block a
release but cannot approve one. Access can be added later by setting both secrets.

GitHub Actions masks secrets in the log, but prints variables in full. The workflow
uses a variable with the same name when a host name secret is missing, so delete the
variables after you add the secrets. Logs of earlier live runs already contain the host
names: masking reduces exposure and does not protect the reader.

The comparison code is printed in the Actions log, so anyone who can read the log
can see it. It is not a credential: it ties the request in the log to the request
on the reader's screen and cannot approve anything without the token. Only present
the token when the code, operation and commit all match a run you approved.

1. Before approving the job, open the live Actions log and check the
   repository, exact commit and intended operation before granting access.
2. Check the printed operation, Maven coordinates, commit, run ID, attempt and
   comparison code in the hardware step log. Compare the code against Pyloros Tray before presenting
   your token. If anything differs, reject the request. An early proof, a
   display failure, cancellation or expiry blocks upload. PIV is the default.
   Both `mastercard-cda` and `emv` require explicit opt-in for each run.
   Mastercard CDA and Visa fDDA bind only 4 challenge bytes. An earlier
   signature from the same card can verify again if those bytes match
   (see [core SECURITY.md](https://github.com/mateusz-klatt/pyloros/blob/master/SECURITY.md#known-limitations)).
   The workflow has no account password or failed-attempt lockout, so the
   **protected environment review is the primary control** for both modes.

### What the approval looks like

A physical reader check (`dry_run=false`, `reader_only=true`) from protected
`master`. Identifying host names are blacked out in the images. The comparison
code is single-use.

1. The run waits for an owner review of the `hardware-test` environment.

   ![Pending review of the hardware-test environment](images/gh-review-pending.png)

2. After approval, the hardware step prints the release metadata and single-use
   comparison code.

   ```text
   Reader check only | PIV P-256 | ie.klatt.pyloros:pyloros:<version>
   Commit <commit SHA>
   Run <run ID> | attempt <attempt>
   <prompt with the comparison code>
   Pyloros hardware approval VERIFIED (PIV P-256)
   ```

   The last line appears only after the token was verified. The first line starts with
   `Upload for validation` or `Upload and publish` for a live release.

3. Pyloros Tray shows the same comparison code. Compare it with the Actions
   log, then present the token to the reader.
4. The run ends only after a verified token proof for that attempt.

   ![Run summary after a verified PIV approval](images/gh-run-summary.png)

The client acknowledges output of the prompt. It cannot verify that
the operator compared it. Token possession is verified for a fresh
session. The token does not sign the Maven bundle or commit. The publishing job
verifies the signed JARs before requesting approval. It then uses the release
GPG key to sign those exact bytes and the POM, without running Maven again.

## One-time owner setup

1. **Verify the `ie.klatt` namespace in Sonatype Central Portal**
   - Sign in to [Sonatype Central Portal](https://central.sonatype.com) and add
     namespace `ie.klatt`.
   - Publish the verification token provided by Sonatype as a DNS `TXT` record
     on `klatt.ie`, then trigger namespace verification in Central Portal.
   - Generate a dedicated Central Portal User Token (username + password) for
     GitHub Actions.

2. **Create and publish a dedicated GPG release signing key**
   - Generate an offline/dedicated RSA 4096 or Ed25519 key pair protected by a
     strong passphrase and an explicit expiration date:
     ```sh
     gpg --full-generate-key
     ```
   - Export the public key and upload it to public OpenPGP keyservers so
     Sonatype Central Portal can validate `.asc` signatures:
     ```sh
     gpg --keyserver hkps://keys.openpgp.org --send-keys <KEY_FINGERPRINT>
     gpg --keyserver hkps://keyserver.ubuntu.com --send-keys <KEY_FINGERPRINT>
     ```
   - Export the ASCII-armored private key for the protected GitHub Environment
     (never commit key material to the repository):
     ```sh
     gpg --armor --export-secret-keys <KEY_FINGERPRINT>
     ```

3. **Configure the protected GitHub Environment `maven-central`**
   - In GitHub repository settings -> **Environments**, create `maven-central`.
   - Configure physical approval and the protection rules above.
   - Add the following 4 **Environment secrets** (do not store them as
     unscoped repository secrets):
     - `MAVEN_CENTRAL_USERNAME` — Central Portal User Token username
     - `MAVEN_CENTRAL_PASSWORD` — Central Portal User Token password
     - `MAVEN_GPG_PRIVATE_KEY` — ASCII-armored private signing key
     - `MAVEN_GPG_PASSPHRASE` — passphrase protecting `MAVEN_GPG_PRIVATE_KEY`

4. **Configure the protected GitHub Environment `release`**
   - Allow only the `master` branch, require an owner review and disable
     administrator bypass.
   - Add only the code signing secrets: `CERTUM_EMAIL`, `CERTUM_OTP`,
     `MACOS_SIGN_P12`, `MACOS_SIGN_PASSWORD`, `MACOS_NOTARY_ISSUER_ID`,
     `MACOS_NOTARY_KEY_ID` and `MACOS_NOTARY_KEY`. Keep the Maven Central and GPG
     secrets in `maven-central`, so that no job can read both.

## JAR signatures

Starting with 1.3.1, the release workflow runs `jarsigner` on all eight JARs.
The signer runs in a separate job with the pinned PKCS#11 provider and
intermediate certificates, including the cross-signed Certum Trusted Network
CA 2. It requests a SHA-256 timestamp for each signature.
Both the signer and the publishing job check the full set against the original
unsigned payloads and verify the Certum leaf thumbprint pinned in
`EXPECTED_WINDOWS_THUMBPRINT`. They also validate the embedded signer and
timestamp chains with only the older Certum Trusted Network CA as a trust
anchor. The
[Certum certificate repository](https://www.certum.eu/en/cert_expertise_root_certificates/)
publishes both pinned certificates. The POM receives only the detached signature.

For an independent check, run the following commands on each downloaded JAR.

```sh
jarsigner -verify -strict -verbose -certs FILE.jar
keytool -printcert -jarfile FILE.jar
gpg --verify FILE.jar.asc FILE.jar
```

Check the certificate fingerprint and timestamp, then verify the GPG signing
key against the published release key. On some JDKs, including Homebrew
OpenJDK 17 on macOS, releases 1.3.2 and 1.4.0 can report
`PKIX path building failed` because their JAR signer chains omit the
cross-signed Certum Trusted Network CA 2. Use a JDK whose trust store
contains Certum Trusted Network CA 2 to verify these already published JARs.

A dry run of a release version uses a disposable, locally trusted test
certificate without a timestamp. SNAPSHOT rehearsals check detached
signatures only.

## Checking JAR signing separately

The 1.3.0 JARs have detached OpenPGP signatures. The Windows DLLs and macOS
libraries inside the native JARs also have platform signatures.

The manual probe in `scripts/verify_jarsigner_pkcs11.py` tests whether a
local JDK can sign two disposable JARs through the Certum PKCS#11 module.
Use a trusted build of `ssign-pkcs11` from the revision pinned in
`release.yml`. Run the probe on a controlled workstation while the shared
signing account is idle. It requests real signatures and timestamps.

Supply `CERTUM_EMAIL` and a fresh six-digit `CERTUM_TOKEN` through the local
process environment. Keep them out of command arguments and shell history.

```sh
python3 -IB scripts/verify_jarsigner_pkcs11.py \
  --pkcs11-lib /trusted/path/libssign_pkcs11.so \
  --cert-chain /trusted/path/ccsca2021.der
```

Use the intermediate certificate for the signing identity. With `--jars`,
the probe signs temporary copies and leaves the input files intact. It
requires strict verification without warnings. It does not publish artifacts
or change the release workflow. CI uses disposable keys for its offline tests.

## Release checklist

1. **Verify dry-run packaging & signing first**
   - Dispatch **Release Maven Central** (`.github/workflows/release.yml`) with
     `ref=<target SHA or tag>` and `dry_run=true` (default).
   - Confirm full tests, strict Javadoc (`-Xdoclint:all`), `META-INF/LICENSE`
     and `META-INF/NOTICE` checks across `.jar` / `-sources.jar` / `-javadoc.jar`,
     the `RemoteClient` class, source and API page in their respective JARs,
     the Javadoc index, absence of `examples/` classes, and local `gpg --verify`
     on all `.asc` files.

2. **Prepare the release commit**
   - Bump `<version>` in `pom.xml` from `-SNAPSHOT` to the target semantic
     version (the live publish job refuses `-SNAPSHOT` versions fail-closed).
   - Confirm `CI` (`test (ubuntu-24.04)`, `test (macos-15)`, `test (windows-2022)`,
     `sonar`) is green on the exact release commit. Live publishing runs enforce
     this automatically via `scripts/check_release_ci.py` before building or
     signing bridges. Do not create the tag: a live run refuses a version that
     already has a tag, a release or a draft.

3. **Dispatch live Central Portal upload**
   - Choose `auto_publish=false` (recommended default so the validated bundle can
     be inspected in Central Portal before clicking **Publish**) or
     `auto_publish=true` before dispatching. Never dispatch a second upload while
     a deployment already exists in Central Portal.
   - Dispatch **Release Maven Central** with `ref=<exact release commit SHA>`,
     `dry_run=false`, `reader_only=false`, and the chosen `auto_publish` setting.
   - Live runs accept only the current tip of `master`.
   - Check the run name before approving the `maven-central` environment. It says
     `AUTO-PUBLISH` when the run will publish without a manual step in Central Portal.
   - When `auto_publish=false`, inspect the deployment by `deploymentId` in
     Sonatype Central Portal and click **Publish** once validation succeeds.

4. **Publish the GitHub release**
   - `Require physical token approval` adds detached signatures to the verified
     JARs and the POM once, verifies that `central-bundle.zip`
     matches the signed files byte for byte, uploads the `maven-release-<version>-<run_id>`
     workflow artifact (`overwrite: false`, with `checksums.txt`) **before** contacting
     Sonatype Central Portal, submits that exact verified in-memory bundle once
     (`--wait-until none`), and records `deploymentId` in the job outputs and summary.
     If a prior attempt on the same run already staged `maven-release-<version>-<run_id>`,
     rerunning `Require physical token approval` fails closed before hardware approval,
     GPG signing, or submission so a submission timeout can never clobber the artifact
     or send a duplicate upload without Portal reconciliation. Because public publication
     verification happens in the separate downstream job, **Re-run failed jobs** after
     confirmed Portal acceptance never repeats token approval, GPG signing, or upload.
   - In both `auto_publish=true` and `auto_publish=false` modes, the separate
     `Wait for Maven Central publication` job (with no release credentials and no upload)
     verifies the preserved `maven-release` artifact against `checksums-sha256` and waits
     up to `3600` seconds for
     `https://repo1.maven.org/maven2/ie/klatt/pyloros/pyloros/<version>/` to serve
     every file with the exact SHA-256 from `checksums.txt` before **Attest the released
     files** and **Create the draft GitHub release** can run. Check Portal validation
     status directly in [Sonatype Central Portal](https://central.sonatype.com/publishing/deployments)
     using the printed `deploymentId`; when `auto_publish=false`, click **Publish**
     after validation succeeds. If `Wait for Maven Central publication` times out before
     publication completes, use **Re-run failed jobs** once Maven Central finishes syncing.
   - The last job leaves a draft release `v<version>` with the same files as on
     Maven Central, their signatures and `checksums.txt`.
   - Wait until Maven Central shows the version. Check that the tag does not exist
     (`git ls-remote origin 'refs/tags/v<version>'`): GitHub would use an existing tag
     and ignore the release commit. Then review the draft and publish it. GitHub
     creates the tag at that moment. Check that it points to the release commit.
   - **If waiting for Maven Central times out or fails:**
     - **Do not run `Require physical token approval` again**: repeating that job
       would upload the same version a second time.
     - Check the `deploymentId` printed in the job summary on
       [Sonatype Central Portal](https://central.sonatype.com) and check
       `https://repo1.maven.org/maven2/ie/klatt/pyloros/pyloros/<version>/` first.
     - The exact signed files and `checksums.txt` are already preserved in the
       `maven-release-<version>-<run_id>` workflow artifact for 30 days.
     - If `Wait for Maven Central publication`, **Attest the released files**, or
       **Create the draft GitHub release** timed out or failed while Central Portal
       succeeded, use **Re-run failed jobs** once Maven Central finishes publishing
       (delete any incomplete draft release first). That re-runs only the failed
       downstream jobs without another upload or token prompt.
