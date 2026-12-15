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
2. One handle per file, held across the load.
   - Open each DLL with `FileChannel.open(path, READ, ExtendedOpenOption.NOSHARE_WRITE,
     ExtendedOpenOption.NOSHARE_DELETE)`. While it is open, nobody can write, rename or
     delete the file. NTFS also refuses to rename a directory above an open file. The
     image loader opens with share READ|DELETE, so it coexists with this handle.
   - Compute the SHA-256 from this channel.
   - Close the handles only after `verifyModules` in step 6.
3. Trusted accounts, by SID only, never by name (names depend on the system language):
   the current user, SYSTEM (S-1-5-18), Administrators (S-1-5-32-544) and TrustedInstaller
   (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464). TrustedInstaller owns
   `C:\` and `C:\Program Files`. `UserPrincipal.equals` compares SIDs. Getting the
   principals for these SIDs from Java still has to be shown on Windows (lookup by SID
   string). If that lookup does not work, the bridge's check in step 6 decides alone,
   and the Java check must not compare names.
4. File ACL. The owner must be a trusted account. No other SID may hold WRITE_DATA,
   APPEND_DATA, DELETE, WRITE_DAC or WRITE_OWNER: core #120 `forbidden_other_public_mask`.
   GENERIC_* rights are mapped to file rights first, and INHERIT_ONLY entries do not
   apply to the object itself. Others may read, since the DLL is not secret.
5. Directory and parent chain, up to the volume root. The owner must be a trusted
   account, because an owner can change the ACL without a WRITE_DAC entry. Foreign SIDs
   must not hold ADD_FILE or DELETE_CHILD on the library directory: either would let
   them plant a dependency next to our DLL. On every directory in the chain they must
   not hold DELETE, DELETE_CHILD, WRITE_DAC or WRITE_OWNER.
6. Two checks, both fail-closed.
   - Before the load, Java reads the ACL with `AclFileAttributeView` while the handles
     are open. In JDK 21, `sun.nio.fs.WindowsSecurityDescriptor` has three gaps:
     - it skips ACE types other than plain allow and deny;
     - it shows a NULL DACL, which grants everyone everything, as an empty list;
     - it does not map GENERIC_*, so an entry with only GENERIC_ALL shows no rights.
     Java therefore refuses an empty list and an allow entry with no rights. Any read
     error or a missing view also means refusal.
   - After the load, `verifyModules(String libPath, String bridgePath)` in the bridge
     repeats steps 3 to 5 on the raw security descriptors (`GetSecurityInfo`) of both
     files and the directory chain. It refuses a NULL DACL and any unknown ACE type.
     This is detection after the fact, not prevention.
   - Residual risk: an unusual ACL set by the owner or an administrator. A foreign
     account without WRITE_DAC cannot add one.
7. Load order and identity, in this order:
   1. Open the handles, compute the digests and run the Java check.
   2. Load `pyloros.dll`, then `pyloros_jni.dll`, each with `System.load(real path)`.
      `JNI_OnLoad` and `DllMain` of the bridge call no pyloros function.
   3. Call `verifyModules` first. Every other native entry point refuses until it
      succeeds.
      - It finds the `pyloros.dll` the bridge actually uses from the address of a
        `__declspec(dllimport)` function, with `GetModuleHandleExW(FROM_ADDRESS |
        UNCHANGED_REFCOUNT)`, not by name. Without `dllimport` the address can be a
        jump stub inside the bridge.
      - It compares volume serial + FileId (`GetFileInformationByHandleEx(FileIdInfo)`)
        of each module's file with the path Java checked.
      - The open handles keep those paths bound to the checked files.
   4. A mismatch, or any Win32 error, means refusal. The binding then refuses
      permanently in that JVM, as with a wrong digest.
8. Dependencies. `pyloros.dll` and the bridge import only system DLLs: link OpenSSL
   and the CRT statically, as pylorosctl does. The packaging check verifies the import
   tables. `System.load` cannot pass `LOAD_LIBRARY_SEARCH_*` flags, so this rule is
   what keeps dependency search away from the library directory.
9. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file, the directory and a
     parent;
   - a GENERIC_ALL-only ACE, an INHERIT_ONLY ACE, a NULL DACL and a foreign owner;
   - an install under `Program Files` (TrustedInstaller) that must pass;
   - a junction in the path, and UNC and `\\?\` paths, which must be refused;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded before ours, which `verifyModules` must catch.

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
