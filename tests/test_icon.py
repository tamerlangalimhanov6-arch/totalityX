"""Tests for the application icon: vector renderer, multi-resolution .ico and QIcon.

Run:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p "test_*.py" -v
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_OWN_DATA_DIR: str | None = None
if "TOTALITYX_DATA_DIR" not in os.environ:
    _OWN_DATA_DIR = tempfile.mkdtemp(prefix="totalityx_icon_tests_")
    os.environ["TOTALITYX_DATA_DIR"] = _OWN_DATA_DIR

from PySide6.QtGui import QImageReader  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.ui.icon import ICON_SIZES, render_icon  # noqa: E402

_APP = QApplication.instance() or QApplication([])


def tearDownModule():
    # Close the rotating log file first: Windows cannot delete an open file.
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    if _OWN_DATA_DIR:
        shutil.rmtree(_OWN_DATA_DIR, ignore_errors=True)


class IconRenderTests(unittest.TestCase):
    def test_sizes_sorted_and_cover_standard_set(self):
        self.assertEqual(list(ICON_SIZES), sorted(ICON_SIZES))
        for size in (16, 24, 32, 48, 64, 128, 256):
            self.assertIn(size, ICON_SIZES)

    def test_render_shape_and_primary_colors(self):
        img = render_icon(256)
        self.assertEqual((img.width(), img.height()), (256, 256))
        # transparent corners: the shield sits on a transparent background
        self.assertEqual(img.pixelColor(0, 0).alpha(), 0)
        self.assertEqual(img.pixelColor(255, 255).alpha(), 0)
        self.assertEqual(img.pixelColor(2, 250).alpha(), 0)
        # shield body is crimson red at the centre
        centre = img.pixelColor(128, 128)
        self.assertGreater(centre.alpha(), 240)
        self.assertGreater(centre.red(), 150)
        self.assertLess(centre.green(), 90)
        self.assertLess(centre.blue(), 90)
        # square-cornered T crossbar is bright white/icy
        crossbar = img.pixelColor(int(256 * 0.27), int(256 * 0.36))
        self.assertGreater(crossbar.red(), 200)
        self.assertGreater(crossbar.green(), 200)
        self.assertGreater(crossbar.blue(), 200)
        # T has sharp corners: a point just outside the top-left corner of the bar is red, not white
        corner_out = img.pixelColor(int(256 * 0.243), int(256 * 0.343))
        self.assertGreater(corner_out.red(), 150)
        self.assertLess(corner_out.green(), 110)

    def test_t_bottom_is_square(self):
        img = render_icon(256)
        # Stem of T: centred near x = 0.3406, spans roughly y 0.345..0.655, width ~0.0684.
        # Inside the stem near the bottom-left corner and at the very bottom centre it must be light.
        inside_bottom = img.pixelColor(int(256 * 0.34), int(256 * 0.64))
        self.assertGreater(inside_bottom.blue(), 200)
        self.assertGreater(inside_bottom.red(), 180)
        # Just below the stem bottom (y ~ 0.67) the shield is red again.
        below = img.pixelColor(int(256 * 0.34), int(256 * 0.675))
        self.assertLess(below.green(), 90)

    def test_x_gradient_end_is_cyan(self):
        img = render_icon(256)
        sample = img.pixelColor(int(256 * 0.72), int(256 * 0.635))
        self.assertGreater(sample.alpha(), 200)
        self.assertGreater(sample.blue(), sample.red())

    def test_every_declared_size_renders(self):
        for size in ICON_SIZES:
            img = render_icon(size)
            self.assertEqual((img.width(), img.height()), (size, size))
            self.assertGreater(img.pixelColor(size // 2, size // 2).alpha(), 0)


class IconFileTests(unittest.TestCase):
    ico_path = ROOT / "assets" / "totalityx.ico"
    png_path = ROOT / "assets" / "totalityx.png"

    def test_ico_is_valid_multiresolution_windows_icon(self):
        data = self.ico_path.read_bytes()
        reserved, kind, count = struct.unpack_from("<HHH", data, 0)
        self.assertEqual((reserved, kind), (0, 1))
        self.assertEqual(count, len(ICON_SIZES))
        sizes = []
        for i in range(count):
            w, h, colors, reserved_b, planes, bpp, nbytes, offset = struct.unpack_from(
                "<BBBBHHII", data, 6 + i * 16
            )
            w = w or 256
            h = h or 256
            self.assertEqual(w, h)
            self.assertEqual((colors, reserved_b, planes, bpp), (0, 0, 1, 32))
            blob = data[offset : offset + nbytes]
            self.assertEqual(len(blob), nbytes)
            if w >= 256:
                self.assertEqual(blob[:8], b"\x89PNG\r\n\x1a\n", "256 px frame must be PNG-compressed")
            else:
                header_size, bw, bh, bplanes, bbpp = struct.unpack_from("<IiiHH", blob, 0)
                self.assertEqual(header_size, 40)
                self.assertEqual((bw, bh, bplanes, bbpp), (w, h * 2, 1, 32))
            sizes.append(w)
        self.assertEqual(sizes, list(ICON_SIZES))

    def test_qt_reads_every_frame_from_ico(self):
        reader = QImageReader(str(self.ico_path))
        reader.setFormat(b"ico")
        self.assertEqual(reader.imageCount(), len(ICON_SIZES))
        seen = []
        for i in range(reader.imageCount()):
            self.assertTrue(reader.jumpToImage(i))
            img = reader.read()
            self.assertFalse(img.isNull(), reader.errorString())
            seen.append((img.width(), img.height()))
        self.assertEqual(seen, [(s, s) for s in ICON_SIZES])

    def test_png_preview_is_256px(self):
        img = QImageReader(str(self.png_path)).read()
        self.assertFalse(img.isNull())
        self.assertEqual((img.width(), img.height()), (256, 256))

    def test_app_icon_has_multiple_pixmaps(self):
        from totalityx.ui.widgets import make_app_icon

        icon = make_app_icon("#7c5cff")
        self.assertFalse(icon.isNull())
        sizes = sorted({(s.width(), s.height()) for s in icon.availableSizes()})
        self.assertEqual(sizes, [(s, s) for s in ICON_SIZES])


if __name__ == "__main__":
    unittest.main()
