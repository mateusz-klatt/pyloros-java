from functools import partial
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import check_bridge

LINUX_SYMBOLS = "0000000000004a10 T JNI_OnLoad\n"
LINUX_DYNAMIC = """
 0x0000000000000001 (NEEDED)             Shared library: [libpyloros.so]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000000e (SONAME)             Library soname: [libpyloros_jni.so]
 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN]
"""
LINUX_LOADER = " 0x0000000000000001 (NEEDED)             Shared library: [ld-linux-aarch64.so.1]\n"
MACOS_SYMBOLS = "0000000000000b40 T _JNI_OnLoad\n"
MACOS_COMMANDS = """bridge:
Load command 3
          cmd LC_ID_DYLIB
         name @rpath/libpyloros_jni.dylib (offset 24)
Load command 10
          cmd LC_LOAD_DYLIB
         name @rpath/libpyloros.dylib (offset 24)
Load command 11
          cmd LC_LOAD_DYLIB
         name /usr/lib/libSystem.B.dylib (offset 24)
Load command 12
          cmd LC_RPATH
         path @loader_path (offset 12)
"""


check_x86_64 = partial(check_bridge.check_linux, "linux-x86_64")
check_aarch64 = partial(check_bridge.check_linux, "linux-aarch64")


class CheckBridgeTest(unittest.TestCase):
    def test_accepts_the_expected_bridge(self):
        check_x86_64(LINUX_SYMBOLS, LINUX_DYNAMIC)
        check_aarch64(LINUX_SYMBOLS, LINUX_DYNAMIC + LINUX_LOADER)
        check_bridge.check_macos(MACOS_SYMBOLS, MACOS_COMMANDS)

    def assert_refused(self, message, check, *output):
        with self.assertRaisesRegex(ValueError, message):
            check(*output)

    def test_refuses_extra_or_missing_exports(self):
        for name, check, symbols, rest in (
            ("linux", check_x86_64, LINUX_SYMBOLS, LINUX_DYNAMIC),
            ("macos", check_bridge.check_macos, MACOS_SYMBOLS, MACOS_COMMANDS),
        ):
            with self.subTest(platform=name):
                self.assert_refused("Exports", check, symbols + "0000000000004b00 T SSL_new\n", rest)
                self.assert_refused("Exports", check, "", rest)

    def test_refuses_other_libraries(self):
        extra = " 0x0000000000000001 (NEEDED)             Shared library: [libssl.so.3]\n"
        self.assert_refused("Libraries", check_x86_64, LINUX_SYMBOLS, LINUX_DYNAMIC + extra)
        self.assert_refused("Libraries", check_aarch64, LINUX_SYMBOLS, LINUX_DYNAMIC + LINUX_LOADER + extra)
        for kind in ("LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB"):
            extra = f"Load command 13\n          cmd {kind}\n         name /opt/libssl.3.dylib (offset 24)\n"
            with self.subTest(kind=kind):
                self.assert_refused("Libraries", check_bridge.check_macos, MACOS_SYMBOLS, MACOS_COMMANDS + extra)

    def test_expects_the_loader_only_on_aarch64(self):
        self.assert_refused("Libraries", check_x86_64, LINUX_SYMBOLS, LINUX_DYNAMIC + LINUX_LOADER)
        self.assert_refused("Libraries", check_aarch64, LINUX_SYMBOLS, LINUX_DYNAMIC)

    def test_refuses_another_platform(self):
        for platform in (None, "macos-aarch64"):
            with self.subTest(platform=platform):
                self.assert_refused("supported Linux platform", check_bridge.check_linux, platform,
                                    LINUX_SYMBOLS, LINUX_DYNAMIC)

    def test_refuses_other_search_paths(self):
        self.assert_refused("Search paths", check_x86_64, LINUX_SYMBOLS,
                            LINUX_DYNAMIC.replace("$ORIGIN", "$ORIGIN:/build"))
        self.assert_refused("Search paths", check_bridge.check_macos, MACOS_SYMBOLS,
                            MACOS_COMMANDS.replace("@loader_path", "/build"))
        self.assert_refused("Search paths", check_bridge.check_macos, MACOS_SYMBOLS,
                            MACOS_COMMANDS.split("Load command 12")[0])

    def test_refuses_the_source_path(self):
        check_bridge.check_source_path(b"binary", Path("/build/source"))
        self.assert_refused("source path", check_bridge.check_source_path, b"x/build/source/a.c", Path("/build/source"))


if __name__ == "__main__":
    unittest.main()
