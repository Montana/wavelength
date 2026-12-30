"""Builds Wavelength.app in the project folder. Run with: .venv/bin/python tools/make_app.py

The logo is wavelength/logo.png. Use tools/make_logo.py to change it, then run this again.
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
APP = os.path.join(ROOT, "Wavelength.app")


def run(*cmd):
    subprocess.run(cmd, check=True, cwd=ROOT)


def main():
    logo = os.path.join(ROOT, "wavelength", "logo.png")
    icons = os.path.join(BUILD, "Wavelength.iconset")
    os.makedirs(icons, exist_ok=True)
    for size in (16, 32, 128, 256, 512):
        for scale, tail in ((1, ""), (2, "@2x")):
            px = str(size * scale)
            subprocess.run(["sips", "-z", px, px, logo, "--out", os.path.join(icons, "icon_%dx%d%s.png" % (size, size, tail))],
                           check=True, stdout=subprocess.DEVNULL)
    icns = os.path.join(BUILD, "Wavelength.icns")
    run("iconutil", "-c", "icns", icons, "-o", icns)
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--windowed", "--log-level", "WARN", "--name", "Wavelength",
        "--icon", icns, "--osx-bundle-identifier", "local.wavelength.analyzer", "--paths", ROOT,
        "--add-data", os.path.join(ROOT, "samples") + ":samples",
        "--add-data", os.path.join(ROOT, "wavelength", "geo.bin") + ":wavelength", "--collect-submodules", "scapy",
        "--exclude-module", "tkinter", "--exclude-module", "IPython", "--exclude-module", "matplotlib",
        "--distpath", os.path.join(BUILD, "dist"), "--workpath", os.path.join(BUILD, "work"), "--specpath", BUILD,
        os.path.join(ROOT, "tools", "launch.py"))
    built = os.path.join(BUILD, "dist", "Wavelength.app")
    run(os.path.join(built, "Contents", "MacOS", "Wavelength"), "--check")
    exe = os.path.join(APP, "Contents", "MacOS", "Wavelength")
    if subprocess.run(["pgrep", "-f", "^" + exe], stdout=subprocess.DEVNULL).returncode == 0:
        print("Wavelength is open, so it was not replaced. The new app is", built)
        return
    if os.path.isdir(APP):
        shutil.rmtree(APP)
    shutil.move(built, APP)
    os.utime(APP)  # Makes Finder notice a changed icon.
    print("Built", APP)


if __name__ == "__main__":
    main()
