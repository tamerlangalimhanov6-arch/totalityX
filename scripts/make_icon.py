"""Generate assets/totalityx.ico (+ assets/totalityx.png preview) from the app's vector icon.

The .ico is a real multi-resolution Windows icon: 16..128 px are stored as 32-bit BMP (DIB)
frames and 256 px is stored as PNG (the standard layout), so Explorer, the taskbar and
PyInstaller pick a crisp frame for every size and DPI.

Usage:
    .venv\\Scripts\\python.exe scripts\\make_icon.py
"""
from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QBuffer, QIODevice  # noqa: E402
from PySide6.QtGui import QImage, QImageReader  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.ui.icon import ICON_SIZES, render_icon  # noqa: E402


def _png_bytes(image: QImage) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.WriteOnly)
    ok = image.save(buffer, "PNG")
    buffer.close()
    if not ok:
        raise RuntimeError("PNG encoding failed")
    return bytes(buffer.data())


def _dib_bytes(image: QImage) -> bytes:
    """32-bit BGRA DIB (BITMAPINFOHEADER + XOR pixels + 1-bit AND mask) for an ICO frame."""
    img = image.convertToFormat(QImage.Format_ARGB32)
    w, h = img.width(), img.height()
    raw = bytes(img.constBits())
    stride = img.bytesPerLine()
    # QImage rows are top-down; DIB rows are stored bottom-up. ARGB32 in memory is B, G, R, A.
    xor = bytearray()
    for y in range(h - 1, -1, -1):
        xor += raw[y * stride : y * stride + w * 4]
    mask_stride = ((w + 31) // 32) * 4
    and_mask = bytearray()
    for y in range(h - 1, -1, -1):
        row = bytearray(mask_stride)
        base = y * stride
        for x in range(w):
            if raw[base + x * 4 + 3] < 128:
                row[x >> 3] |= 0x80 >> (x & 7)
        and_mask += row
    header = struct.pack(
        "<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(xor) + len(and_mask), 0, 0, 0, 0
    )
    return header + bytes(xor) + bytes(and_mask)


def build_ico(sizes: tuple[int, ...] = ICON_SIZES) -> bytes:
    frames: list[tuple[int, bytes]] = []
    for size in sorted(sizes):
        img = render_icon(size)
        frames.append((size, _png_bytes(img) if size >= 256 else _dib_bytes(img)))
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    data = bytearray()
    for size, blob in frames:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset + len(data))
        data += blob
    return header + bytes(entries) + bytes(data)


def main() -> int:
    app = QApplication(sys.argv)  # noqa: F841 (needed for Qt image plugins)
    out_dir = ROOT / "assets"
    out_dir.mkdir(exist_ok=True)

    ico_path = out_dir / "totalityx.ico"
    ico_path.write_bytes(build_ico())

    preview = render_icon(256)
    preview.save(str(out_dir / "totalityx.png"), "PNG")

    reader = QImageReader(str(ico_path))
    reader.setFormat(b"ico")
    count = reader.imageCount()
    if count != len(ICON_SIZES):
        raise RuntimeError(f"ICO frame count mismatch: {count} != {len(ICON_SIZES)}")
    print(f"saved {ico_path} ({ico_path.stat().st_size} bytes, frames={count}, sizes={list(ICON_SIZES)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
