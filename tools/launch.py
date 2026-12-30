"""Entry point of the packaged app."""
import sys

if sys.argv[1:2] == ["--read-packets"]:  # The capture's helper process, which must not open a window.
    from wavelength import reader
    reader.main(sys.argv[2:])
else:
    from wavelength.app import main
    sys.exit(main())
