# Before the first real package

* Protected library directory contract: owner, parent chain and Windows ACLs.
  POSIX checks exist in `NativeLibraries`; Windows ACL checks are not implemented.
  The Windows loader rules below must hold before the first release that ships
  native libraries.
* Inspect the installed artifacts for every RID (win-x64, linux-x64, linux-arm64,
  osx-arm64): rpath/runpath, exported symbols (only `JNI_OnLoad` in the bridge),
  dependencies match the core contract (no exported OpenSSL symbols; the library
  coexists in-process with the platform TLS stack), no absolute build paths.
* Package the native libraries per RID inside or beside the jar, with their SHA-256.
* When native libraries are bundled, add the core THIRD_PARTY_NOTICES (OpenSSL) to the jar.
* Run the contract test against the real libpyloros, not only the test double.

# Windows loader (pyloros.dll and pyloros_jni.dll)

Threat: another local account, or a sandbox with write access to the directory,
replaces or plants a DLL between the check and `System.load`, or next to our DLL.

1. Paths. The application passes an explicit directory, as on POSIX.
   - Refuse UNC paths and the `\\?\`, `\\.\` and `\??\` prefixes, as core #121 does.
   - Resolve the real path first (`toRealPath()`, which follows junctions and
     symlinks). Check and load exactly that path.
   - Never extract to `%TEMP%` by default: it can carry non-inherited Modify ACEs for
     foreign SIDs (seen on a fleet host). If extraction is ever added, create the
     directory with a protected DACL (TokenUser, SYSTEM, Administrators; OI+CI), not
     inherited from its parent, and check it with the rules below.
2. Design: the bridge does not import `pyloros.dll`.
   - On Windows, `pyloros_jni.dll` imports only system DLLs. Java checks and loads only
     the bridge.
   - The bridge then checks and loads `pyloros.dll` itself, natively and before it is
     loaded. It takes every pyloros function with `GetProcAddress` from the HMODULE
     its own `LoadLibraryExW` returned, into a function table.
   - Linux and macOS keep the direct import.
   - Benefits:
     - the full check of `pyloros.dll` is prevention, not detection after the fact;
     - a lookalike `pyloros.dll` already in the process does not matter, because a
       full-path load gives a separate module;
     - Java's ACL gaps (step 6) affect only the bridge.
3. Trusted accounts, by SID only, never by name (names depend on the system language):
   the current user, SYSTEM (S-1-5-18), Administrators (S-1-5-32-544) and TrustedInstaller
   (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464). TrustedInstaller owns
   `C:\` and `C:\Program Files`. `UserPrincipal.equals` compares SIDs.
   **To check on Windows:** getting the principals for these SIDs from Java by SID
   string, and that an install under `Program Files` passes. If the SID lookup does not
   work, the bridge's own check (step 7) decides alone, and the Java check must not
   compare names.
4. File ACL. The owner must be a trusted account. No other SID may hold WRITE_DATA,
   APPEND_DATA, DELETE, WRITE_DAC or WRITE_OWNER: core #120 `forbidden_other_public_mask`.
   GENERIC_* rights are mapped to file rights first, and INHERIT_ONLY entries do not
   apply to the object itself. Others may read, since the DLL is not secret.
5. Directory and parent chain, up to the volume root. The owner must be a trusted
   account, because an owner can change the ACL without a WRITE_DAC entry. Foreign SIDs
   must not hold ADD_FILE or DELETE_CHILD on the library directory: either would let
   them plant a dependency next to our DLL. On every directory in the chain they must
   not hold DELETE, DELETE_CHILD, WRITE_DAC or WRITE_OWNER.
6. The bridge, checked from Java before `System.load`.
   - Open it with `FileChannel.open(path, READ, ExtendedOpenOption.NOSHARE_WRITE,
     ExtendedOpenOption.NOSHARE_DELETE)` and compute its SHA-256 from that channel.
     While the channel is open, nobody can write, rename or delete the file. NTFS also
     refuses to rename a directory above an open file. The image loader opens with
     share READ|DELETE, so it coexists with this handle.
   - Keep the handle open for the life of the module. Once it is closed, the mapped DLL
     can be renamed, which unbinds the path from the checked file.
   - Read the ACL with `AclFileAttributeView` while the handle is open. In JDK 21,
     `sun.nio.fs.WindowsSecurityDescriptor` has three gaps:
     - it skips ACE types other than plain allow and deny;
     - it shows a NULL DACL, which grants everyone everything, as an empty list;
     - it does not map GENERIC_*, so an entry with only GENERIC_ALL shows no rights.
     Java therefore refuses an empty list and an allow entry with no rights. Any read
     error or a missing view also means refusal.
   - `JNI_OnLoad` and `DllMain` of the bridge do no pyloros work. On Windows the ABI
     check that `JNI_OnLoad` runs today (`pyloros_abi_version()`) moves into `loadCore`,
     after the checks. Java refuses the bridge before `System.load` unless its
     directory is trusted and its digest matches. The first native call
     re-checks the bridge's own file and directory chain on the raw descriptor
     (`GetSecurityInfo`: NULL DACL and unknown ACE types are refused).
   - That re-check is detection after the fact, since the bridge is already loaded.
     Residual risk: an unusual ACL set by the owner or an administrator; a foreign
     account without WRITE_DAC cannot add one.
7. `pyloros.dll`, checked and loaded by the bridge in a native `loadCore(String path,
   byte[] sha256)`. Every other native entry point refuses until it succeeds.
   1. Open the file with `CreateFileW` with share READ only. Keep the handle for the
      life of the module (step 6).
   2. Check the file and the directory chain on the raw descriptor from that handle
      (steps 3 to 5; a NULL DACL or an unknown ACE type means refusal).
   3. Compute the SHA-256 from the same handle and compare it with the expected digest.
   4. `LoadLibraryExW(real path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
   5. Compare volume serial + FileId (`GetFileInformationByHandleEx(FileIdInfo)`) of the
      handle with the file of the returned module (`GetModuleFileNameW`).
   6. Bind the function table from that HMODULE only, and check the ABI.
   A mismatch, or any Win32 error, means refusal.
   - A failure before any load, such as a wrong digest, can be retried with correct
     files, as on POSIX today (`FreshJvmProbe` fresh-load).
   - An inconsistency found after a load (identity, raw DACL, ABI) refuses permanently
     in that JVM.
   - Either way, no part of the API is usable after a failed initialisation, and a
     test shows it.
8. Dependencies.
   - `pyloros.dll` and the bridge import only system DLLs: link OpenSSL and the CRT
     statically, as pylorosctl does.
   - Link both with `/DEPENDENTLOADFLAG:0x800` (LOAD_LIBRARY_SEARCH_SYSTEM32), so their
     imports never search the library directory. This works for the bridge only
     because it no longer imports `pyloros.dll`.
   - The packaging check verifies the import tables and that load-config field.
9. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file, the directory and a
     parent;
   - a GENERIC_ALL-only ACE, an INHERIT_ONLY ACE, a NULL DACL and a foreign owner;
   - an install under `Program Files` (TrustedInstaller) that must pass;
   - a junction in the path, and UNC and `\\?\` paths, which must be refused;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded first: every call must still land in ours.

# CI

* Windows job: the test double uses pthreads; port it (or build it with MinGW) before
  adding windows-2022 to the matrix.
* JaCoCo floors are the measured 98.9% lines / 89.3% branches (2026-12-15, mock only).
  Left: the Windows branch without POSIX attributes (needs the Windows job), a foreign
  directory owner (needs another account), SHA-256 missing from the JDK, the managed ABI
  check (JNI_OnLoad refuses first), short-circuit branches in the DNS/code checks, and
  the second release of a handle. Close them or exclude them by name, then go to 100%.
* Set a JNI coverage baseline from the Linux gcovr report and test more error paths.
* Separate `hardware-test` workflow: manual, master only, maintainer approval, with its
  own CI client certificate. Never a CA key in Actions.
