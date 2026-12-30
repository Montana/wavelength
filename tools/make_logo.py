"""Turns any picture into the app logo: centered on a white rounded tile, saved as wavelength/logo.png.

Run with: .venv/bin/python tools/make_logo.py picture.png
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QRect, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wavelength", "logo.png")
FAINT = 40  # Pixels more transparent than this (of 255) are leftovers from background removal.


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    app = QGuiApplication(sys.argv)  # noqa: F841 (Qt needs it while drawing)
    art = QImage(sys.argv[1]).convertToFormat(QImage.Format.Format_ARGB32)
    if art.isNull():
        sys.exit("Could not read " + sys.argv[1])
    xs, ys = [], []
    for y in range(art.height()):
        for x in range(art.width()):
            alpha = art.pixel(x, y) >> 24
            if alpha >= FAINT:
                xs.append(x)
                ys.append(y)
            elif alpha:
                art.setPixel(x, y, 0)
    if not xs:
        sys.exit("The picture is empty.")
    art = art.copy(QRect(min(xs), min(ys), max(xs) - min(xs) + 1, max(ys) - min(ys) + 1))

    img = QImage(1024, 1024, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)
    q = QPainter(img)
    q.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.SmoothPixmapTransform)
    tile = QPainterPath()
    tile.addRoundedRect(QRectF(100, 100, 824, 824), 186, 186)  # The usual macOS icon shape.
    q.fillPath(tile, QColor("#ffffff"))
    q.setPen(QPen(QColor(0, 0, 0, 28), 2))
    q.drawPath(tile)
    art = art.scaled(650, 650, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
    q.drawImage((1024 - art.width()) // 2, (1024 - art.height()) // 2, art)
    q.end()
    if not img.save(OUT):
        sys.exit("Could not write " + OUT)


if __name__ == "__main__":
    main()
