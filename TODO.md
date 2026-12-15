# Before the first real package

* Protected library directory contract: owner, parent chain and Windows ACLs.
  POSIX checks exist in `NativeLibraries`; Windows ACL checks are not implemented.
  Windows loader rules below. They must hold before the first release that ships
  native libraries.

# Windows loader (pyloros.dll and pyloros_jni.dll)

Threat: another local account, or a sandbox with write access to the directory,
replaces or plants a DLL between the check and `System.load`, or next to our DLL.

1. Paths. The application passes an explicit directory, as on POSIX. Never extract to
   `%TEMP%` by default: it can carry non-inherited Modify ACEs for foreign SIDs (seen on
   a fleet host). If extraction is ever added, create the directory with a protected
   DACL (TokenUser, SYSTEM, Administrators; OI+CI), not inherited from its parent, and
   check it with the rules below like any other directory.
2. One handle per file, held across the load. Open each DLL with
   `FileChannel.open(path, READ, ExtendedOpenOption.NOSHARE_WRITE,
   ExtendedOpenOption.NOSHARE_DELETE)`. While it is open, nobody can write, rename or
   delete the file. NTFS also refuses to rename a directory above an open file. The
   image loader opens with share READ|DELETE, so it coexists with this handle. Compute
   the SHA-256 from this channel. Close the handle only after the identity check in 6.
3. File ACL. Read it with `AclFileAttributeView` while the handle is open, so the path
   cannot be swapped. The owner must be the current user, SYSTEM or Administrators.
   No other SID may hold WRITE_DATA, APPEND_DATA, DELETE, WRITE_DAC or WRITE_OWNER.
   Others may read, since the DLL is not secret. Keep the same masks as core #116.
4. Directory ACL. The same rules apply to the library directory. In addition, no
   foreign SID may hold ADD_FILE or DELETE_CHILD, because that would let it plant a
   dependency next to our DLL. Check the parent chain up to the volume root for
   DELETE_CHILD and WRITE_DAC/WRITE_OWNER held by foreign SIDs.
5. Fail closed. An unreadable ACL, an unknown ACE type or a missing
   `AclFileAttributeView` means refusal. There is no fallback to a weaker check.
6. Load order and identity.
   - Load `pyloros.dll` first with `System.load(full path)`, never a bare name, then
     `pyloros_jni.dll`. The bridge's import of `pyloros.dll` binds to the module
     already loaded, so verify that module before the bridge is loaded.
   - Java cannot read a FileId: `fileKey()` is null on Windows. The bridge therefore
     checks identity in a native `verifyModules(String libPath, String bridgePath)`.
     It is the first call after load, and every other native entry point refuses
     until it succeeds:
     - `GetModuleHandleExW` gives the loaded `pyloros.dll` and the bridge's own
       module, `GetModuleFileNameW` their paths;
     - it compares volume serial + FileId (`GetFileInformationByHandleEx(FileIdInfo)`)
       of each module with the path Java checked.
   - The handles from step 2 keep those paths bound to the checked files.
   - A mismatch, or any Win32 error, means refusal. The binding then refuses
     permanently in that JVM, as with a wrong digest.
7. Dependencies. `pyloros.dll` and the bridge import only system DLLs: link OpenSSL
   and the CRT statically, as pylorosctl does. The packaging check verifies the import
   tables. The JDK's `System.load` cannot pass `LOAD_LIBRARY_SEARCH_*` flags, so this
   rule is what keeps dependency search away from the library directory.
8. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file and on the directory;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded before ours, which the identity check must catch.

* Inspect the installed artifacts for every RID (win-x64, linux-x64, linux-arm64,
  osx-arm64): rpath/runpath, exported symbols (only `JNI_OnLoad` in the bridge),
  dependencies match the core contract (no exported OpenSSL symbols; the library
  coexists in-process with the platform TLS stack), no absolute build paths.
* Package the native libraries per RID inside or beside the jar, with their SHA-256.
* When native libraries are bundled, add the core THIRD_PARTY_NOTICES (OpenSSL) to the jar.
* Run the contract test against the real libpyloros, not only the test double.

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
