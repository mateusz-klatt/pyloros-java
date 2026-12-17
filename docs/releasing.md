# Releasing `pyloros-java` to Maven Central

Releases use the `release` Maven profile in `pom.xml` together with the manual
`.github/workflows/release.yml` workflow (`workflow_dispatch`). Default CI
(`mvn verify` / `./run-tests.sh`) does not activate signing or Central Portal
deployment.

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
   - Require manual reviewer approval (repository owner) and restrict deployment
     branches/tags to protected release refs (`master` / `v*` tags).
   - Add the following 4 **Environment secrets** (do not store them as
     unscoped repository secrets):
     - `MAVEN_CENTRAL_USERNAME` — Central Portal User Token username
     - `MAVEN_CENTRAL_PASSWORD` — Central Portal User Token password
     - `MAVEN_GPG_PRIVATE_KEY` — ASCII-armored private signing key
     - `MAVEN_GPG_PASSPHRASE` — passphrase protecting `MAVEN_GPG_PRIVATE_KEY`

## Release checklist

1. **Verify dry-run packaging & signing first**
   - Dispatch **Release Maven Central** (`.github/workflows/release.yml`) with
     `ref=<target SHA or tag>` and `dry_run=true` (default).
   - Confirm full tests, strict Javadoc (`-Xdoclint:all`), `META-INF/LICENSE`
     and `META-INF/NOTICE` checks across `.jar` / `-sources.jar` / `-javadoc.jar`,
     absence of `examples/` classes, and local `gpg --verify` on all `.asc` files.

2. **Prepare the release commit**
   - Bump `<version>` in `pom.xml` from `-SNAPSHOT` to the target semantic
     version (the live publish job refuses `-SNAPSHOT` versions fail-closed).
   - Confirm `CI` (`test (ubuntu-24.04)`, `test (macos-15)`, `sonar`) is green
     on the exact release commit and tag it.

3. **Dispatch live Central Portal upload**
   - Dispatch **Release Maven Central** with `ref=<exact release commit SHA or tag>`,
     `dry_run=false`, and `auto_publish=false` (recommended default so the
     validated bundle can be inspected in Central Portal before final release).
   - Approve the `maven-central` GitHub Environment gate.
   - Inspect the validated deployment in Sonatype Central Portal and click
     **Publish** (or re-run with `auto_publish=true` if automated release is
     desired).
