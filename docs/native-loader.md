# How the native libraries are loaded

`NativeLibraries.load` and `NativeLibraries.loadBundled` are the only public ways to load
`libpyloros` and the JNI bridge. They check both files first. This page is for people who
review these checks or choose where to install the libraries. The code is in
`NativeLibraries.java`, `BundledNatives.java` and `native/jni/pyloros_win_loader.c`.

**The danger:** another account on the same computer, or a sandbox that can write to the
directory, replaces a library or puts another one next to it. The checks do not help
against an administrator, or against a program that already runs under your account.

## On every system

1. Both paths are absolute and lead to the same directory.
2. The SHA-256 of each file is the expected one. It cannot be left out.
3. The version of `libpyloros` fits.

If a path or a digest is refused before anything was loaded, the program can call `load`
again. After a success, a second call with the same files and digests does nothing, and one
with other files fails.

## On Linux and macOS

- Both files are regular files. Neither they nor their directory are links. On Linux the
  directories above may not be links either. On macOS they may, for example `/var`. Then
  the real directories have to pass as well, and the files are loaded from there.
- They, their directory and every directory above it belong to `root` or to the current
  account, and neither the group nor others may write to them. This is why a shared
  directory such as `/tmp` is refused.
- `libpyloros` is loaded first, by its full path. The bridge finds it by name, so it makes
  sure that it got the file next to itself. If the process has already loaded another
  `libpyloros`, the load fails with an `UnsatisfiedLinkError`.

Java compares the owner by account name. If the user ID has no name, as in some
containers, only directories of `root` pass. Install the libraries as `root` there, or
give the user an entry in `/etc/passwd`.

## On Windows

The bridge does not import `pyloros.dll`, and Java loads only the bridge. The bridge then
checks `pyloros.dll` itself, loads it by its full path and takes every function from exactly
this module. So `pyloros.dll` is fully checked before any of its code runs, and another
`pyloros.dll` in the process does not matter.

Java does this first:

1. The paths start with a drive letter. Network paths and prefixes such as `\\?\` are
   refused.
2. Links and junctions are resolved, and the result has to pass the same rules.
3. Both files are opened so that nobody can write to them, rename or delete them. This
   fails if a program already has one of them open for writing.
4. Both digests are compared, and the bridge is loaded.

Then the bridge checks everything again without relying on Java:

- **Path.** The drive is a local disk, not a network drive or a folder from `subst`. No
  part of the resolved path is a link, a junction or a short 8.3 name.
- **Permissions.** The owner of both files and of every directory above them is a trusted
  account. Other accounts may read, but not do the following:

  | On | Other accounts may not |
  | --- | --- |
  | the files | write, append, delete, change the permissions or the owner |
  | their directory | create files, delete files in it, delete it, change the permissions or the owner |
  | every directory above | delete anything in it, delete it, change the permissions or the owner |

  Trusted accounts are the current user, `SYSTEM`, `Administrators` and
  `TrustedInstaller`, which owns `C:\` and `C:\Program Files`. They are compared by their
  ID, because the names depend on the language of Windows. A missing permission list, an
  entry of an unknown kind and any error while reading also mean no.
- **Digest.** The SHA-256 of `pyloros.dll` is computed again, from the file that the bridge
  holds open.
- **Load.** Windows looks for other libraries in `System32` only. The loaded module must be
  the file that was checked, compared by its file ID.

Any failure after the bridge was loaded is final: no later call can use Pyloros in this
JVM. That includes a network drive or a folder from `subst`, which only the bridge can
recognise. Both files stay open until the process ends.

**What remains:** the permissions of the bridge itself are checked only after it was
loaded. Until then its digest and the open file protect it, and Windows looks for its
imports in `System32` only. Java cannot do this check: its view of the permissions leaves
out some kinds of entries and shows a missing list as an empty one.

A directory under `%LOCALAPPDATA%` passes with its normal permissions. `%TEMP%` can have
entries for other accounts, so do not unpack the libraries there.

## `loadBundled`

It unpacks both files from the `natives-<platform>` JAR and passes them to `load`.

- It checks the directory before it writes. On Windows this first check only finds common
  mistakes, for example a directory in which everybody may write, or a path with a link or a
  short 8.3 name. The bridge decides.
- The files go to a subdirectory that is named after both digests, so versions never
  replace each other. Each file is written under a temporary name first, and a file that is
  already there is left alone.
- The digests come from the main JAR. They find changed files on the disk, but not a
  replaced JAR. To check a JAR, see [JAR signatures](releasing.md#jar-signatures).

## What the release checks

`scripts/check_bridge.py` and `native/cmake/verify_windows_bridge.cmake` stop a release if
the bridge exports anything other than `JNI_OnLoad`, or if it needs a library that is not
part of the system. On Linux and macOS it may also need `libpyloros`, from its own
directory.

What is not checked or tested yet is in
[issue 53](https://github.com/mateusz-klatt/pyloros-java/issues/53).
