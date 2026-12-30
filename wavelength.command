#!/bin/sh
# Double-click in Finder, or run ./wavelength.command [file.pcap] in Terminal.
# The first run creates .venv and installs the packages in requirements.txt.
cd "$(dirname "$0")" || exit 1
if [ ! -f .venv/ready ]; then
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "Wavelength needs Python 3.10 or later."; exit 1; }
    python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && touch .venv/ready || exit 1
fi
exec .venv/bin/python -m wavelength "$@"
