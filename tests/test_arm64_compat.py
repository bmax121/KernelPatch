# SPDX-License-Identifier: GPL-2.0-or-later
"""Host-side checks only; these do not replace kernel/device boot tests."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAP = (ROOT / "kernel/base/map.c").read_text()
SYMBOL = (ROOT / "tools/symbol.c").read_text()


def compile_and_run(source):
    with tempfile.TemporaryDirectory(prefix="kp-arm64-compat-") as directory:
        work = Path(directory).resolve()
        assert work.is_relative_to(Path(tempfile.gettempdir()).resolve())
        exe = work / ("test.exe" if os.name == "nt" else "test")
        if isinstance(source, Path):
            path = source
        else:
            path = work / "test.c"
            path.write_text(source)
        compiler = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(compiler + ["-std=c11", "-Wall", "-Wextra", "-Werror",
                                  str(path), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


class Arm64Compat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        match = re.search(r"#define SCRATCH_DESC_PAGE \((0x[0-9a-fA-F]+)ull\)", MAP)
        if match is None:
            raise AssertionError("scratch descriptor not found")
        cls.descriptor = int(match[1], 16)

    def test_legacy_scratch_permissions(self):
        self.assertEqual(self.descriptor & 0xc0, 0)  # EL1 RW, no EL0 access.
        self.assertTrue(self.descriptor & (1 << 53))
        self.assertTrue(self.descriptor & (1 << 54))
        self.assertEqual(self.descriptor & 3, 3)

    def test_pie_scratch_permissions(self):
        bits = (6, 51, 53, 54)
        index = sum(((self.descriptor >> bit) & 1) << n for n, bit in enumerate(bits))
        self.assertEqual(index, 14)

    def test_fallback_block_uses_same_permissions(self):
        self.assertRegex(MAP, r"SCRATCH_DESC_PAGE\s*&\s*~2ull")
        self.assertEqual((self.descriptor & ~2) & 3, 1)

    def test_restore_page_copy_model(self):
        # Model the loop's page bounds; source anchoring guards the regression.
        source = (ROOT / "kernel/base/start.c").read_text()
        self.assertRegex(source, r"align_floor\(start,\s*page_size\)")
        for page_size in (4096, 16384, 65536):
            for offset in (0, 8, page_size // 2, page_size - 8):
                for size in (8, page_size - 8, page_size, page_size + 8, 2 * page_size):
                    start = 4 * page_size + offset
                    end = start + size
                    actual = []
                    for page in range(start // page_size * page_size, end, page_size):
                        a, b = max(start, page), min(end, page + page_size)
                        self.assertGreaterEqual(a, page)
                        self.assertLessEqual(b, page + page_size)
                        actual.extend(range(a, b, 8))
                    self.assertEqual(actual, list(range(start, end, 8)))

    def test_physical_memblock_api_first(self):
        body = SYMBOL.split("int fillin_map_symbol(", 1)[1]
        physical = body.index('get_symbol_offset_zero(kallsym, img_buf, "memblock_phys_free")')
        legacy = body.index('get_symbol_offset_exit(kallsym, img_buf, "memblock_free")')
        self.assertLess(physical, legacy)

    def test_pac_rewrite_expressions(self):
        # Compile the actual expressions from both patch sites, not a reimplementation.
        expressions = re.findall(r"\(insn == 0xD503233F \|\| insn == 0xD503237F\)\s*\? BTI_C : NOP", SYMBOL)
        self.assertEqual(len(expressions), 2)
        constants = dict(re.findall(r"#define\s+(NOP|BTI_C)\s+(0x[0-9a-fA-F]+)", SYMBOL))
        self.assertEqual(int(constants["BTI_C"], 16), 0xD503245F)
        self.assertEqual(int(constants["NOP"], 16), 0xD503201F)
        source = "#include <assert.h>\n#include <stdint.h>\n"
        source += "".join(f"#define {name} {value}\n" for name, value in constants.items())
        for n, expression in enumerate(expressions):
            source += f"static uint32_t rewrite{n}(uint32_t insn) {{ return {expression}; }}\n"
        source += "int main(void) {\n"
        for n in range(2):
            for insn, expected in ((0xD503233F, "BTI_C"), (0xD503237F, "BTI_C"),
                                   (0xD50323BF, "NOP"), (0xD50323FF, "NOP")):
                source += f"assert(rewrite{n}(0x{insn:x}) == {expected});\n"
        compile_and_run(source + "return 0; }\n")

    def test_avc_abis(self):
        compile_and_run(ROOT / "tests/avc_compat_test.c")


if __name__ == "__main__":
    unittest.main(verbosity=2)
