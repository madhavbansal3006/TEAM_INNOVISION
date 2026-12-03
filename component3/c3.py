#!/usr/bin/env python3
"""Component 3 command line. See docs/cli_v1.md.

Usage, from the project folder:  python3 -I component3/c3.py --help
"""
import os
import sys

if sys.version_info < (3, 9):
    sys.exit("Component 3 needs Python 3.9 or later.")

sys.dont_write_bytecode = True
# Added last, so nothing here can replace a standard library module.
sys.path.append(os.path.dirname(os.path.realpath(__file__)))

from component3_cli.early import fill_closed_streams  # noqa: E402

CLOSED = fill_closed_streams()  # must run before every other import; see early.py

from component3_cli.main import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(closed=CLOSED))
