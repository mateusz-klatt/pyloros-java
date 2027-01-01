# How the native libraries are loaded

`NativeLibraries.load` and `NativeLibraries.loadBundled` are the only public ways to load
`libpyloros` and its JNI bridge (`libpyloros_jni.so`, `libpyloros_jni.dylib` or
`pyloros_jni.dll`). They check both files first. This page is for people who review these
checks or choose where to install the libraries. The code is in `NativeLibraries.java`,
`BundledNatives.java`, `native/jni/pyloros_jni.c` and `native/jni/pyloros_win_loader.c`.

**The danger:** another account on the same computer, or a sandbox that can write to the
directory, replaces a library or puts another one next to it. The checks do not help
against an administrator, or against a program that already runs under your account.

## On every system

- **Paths.** Both are absolute, have no `.` or `..`, and name the same directory.
- **Digests.** The SHA-256 of each file is the expected one. The program has to give both
  digests. For `loadBundled` they come from the main JAR. Never take them from a file next
  to the libraries.
- **Version.** After the load, the version of `libpyloros` has to fit.

A path or digest of the wrong form gives an `IllegalArgumentException`, a refused file or
directory a `SecurityException`, and a library that does not load or does not fit an
`UnsatisfiedLinkError`. If a path or a digest is refused before anything was loaded, the
program can call `load` again. After a success, a second call with the same files and
digests does nothing, and one with other files fails.

## On Linux and macOS

- Both files are regular files. Neither they nor their directory are links. On Linux the
  directories above may not be links either. On macOS they may, for example `/var`. Then
  the real directories have to pass as well, and the files are loaded from there.
- They, their directory and every directory above it belong to `root` or to the current
  account, and neither the group nor others may write to them. This is why a shared
  directory such as `/tmp` is refused.
- `libpyloros` is loaded first, by its full path. The bridge gets it by name, so it makes
  sure that it got the `libpyloros.so` or `libpyloros.dylib` next to itself. If the process
  has already loaded another one, the load fails with an `UnsatisfiedLinkError`. The bridge
  cannot notice a file that was replaced after native code had loaded it from this very
  path. Then the old library stays in use.

On macOS an access list (`chmod +a`) can let another account change a file whose owner and
mode look safe. Java has no API for these lists there, so it runs `/bin/ls -lden` for both
files and for all these directories. An entry that allows anything but reading is refused,
no matter for whom, so also one for `root` or the current account: `chmod -N <path>` removes
the list. An entry that cannot be read is refused, too, and so is everything if the program
may not start `/bin/ls` or if it does not finish within 30 seconds. Entries that deny something
pass: macOS puts one on every home directory. On Linux the mode is enough: its group part
shows the most that a POSIX access list (`setfacl`) allows to other accounts. On a network
volume the server can have rules of its own, which no check on this computer can see.

On Linux the owner is compared by user ID, so a user without an account name, as in some
containers, can own the libraries. The current user is the owner of `/proc/self`. On macOS,
and on Linux without `/proc`, the account names are compared, and the current one comes
from the system property `user.name`.

**What remains on macOS:** the loader does not notice two things.

- A volume can be mounted so that it ignores owners (`noowners`, usual for external disks).
  All files on it then seem to belong to the current account. Keep the libraries on a volume
  that respects owners.
- If the program was started with `DYLD_LIBRARY_PATH`, the system first looks in those
  directories for a library with the same file name, and loads it without any check. Start
  the program without this variable.

## On Windows

The bridge does not import `pyloros.dll`, and Java loads only the bridge. The bridge then
checks `pyloros.dll`, loads it by its full path and takes every function from exactly this
module. So the path, the permissions and the digest of `pyloros.dll` are checked before any
of its code runs, and another `pyloros.dll` in the process does not matter.

Java does this first:

1. The paths start with a drive letter. Network paths are refused, and so are prefixes such
   as `\\?\`, unless Java has removed them before.
2. Links and junctions are resolved, and the result has to pass the same rules.
3. Both files are opened so that nobody can write to them, rename or delete them. This
   fails if a program already has one of them open for writing.
4. Both digests are compared, and the bridge is loaded.

Java does not look at the kind of drive or at permissions here. The bridge does. It gets
both paths and the digest of `pyloros.dll` from Java and checks:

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

  An installer for all users should put both libraries into their own directory, give it and
  the files to the group `Administrators`, and leave nobody else a right to change them. If
  an administrator copies the files by hand instead, they can belong to that one account, and
  the loader refuses them for everybody else.
- **Digest.** The SHA-256 of `pyloros.dll` is computed again, from the file that the bridge
  holds open.
- **Load.** The process has not loaded a library from this path before. Windows looks for
  other libraries in `System32` only. The loaded module must be the file that was checked,
  compared by its file ID.

After a success, both files stay open until the process ends. Any failure after the bridge
was loaded is final: no later call can use Pyloros in this JVM.

**What remains:** the bridge itself is loaded before anybody has looked at its drive and at
the permissions. Until then only its digest and the open file protect it, and Windows looks
for its imports in `System32` only. **Never put the libraries on a network drive.** The
bridge refuses it, but its code runs by then, and a server could deliver another file than
the one that Java has checked. Java cannot check the permissions itself: its view of them
leaves out some kinds of entries and shows a missing list as an empty one.

`%TEMP%` can have entries for other accounts, so do not unpack the libraries there. Use a
directory under `%LOCALAPPDATA%`.

## `loadBundled`

It unpacks both files from the `natives-<platform>` JAR and passes them to `load`.

- It checks the directory before it writes. On Windows this first check only finds common
  mistakes: a path with a link or a short 8.3 name, or a directory in which a group such as
  `Everyone` may write, and this only under the English name of the group. The bridge
  decides.
- The files go to a subdirectory that is named after both digests, so versions never
  replace each other. On Windows it inherits the permissions of the directory that the
  program chose. Each file is written under a temporary name first, and a file that is
  already there is left alone.
- The digests find changed files on the disk, but not a replaced JAR. To check a JAR, see
  [JAR signatures](releasing.md#jar-signatures).

## What the release checks

`scripts/check_bridge.py` and `native/cmake/verify_windows_bridge.cmake` stop a release if
the bridge exports anything other than `JNI_OnLoad`, or if it needs a library that is not
part of the system. On Linux and macOS it may also need `libpyloros`, from its own
directory. On Linux the system has to look up all functions when it loads the bridge, so
that a library loaded later cannot take their place. The bridge must not contain the path of the
sources either.
