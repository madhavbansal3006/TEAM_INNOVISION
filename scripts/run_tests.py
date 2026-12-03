#!/usr/bin/env python3
"""Run the unit tests.  Usage:  python3 -I scripts/run_tests.py"""
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.dont_write_bytecode = True
suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"))
result = unittest.TextTestRunner(verbosity=1).run(suite)
sys.exit(not (result.wasSuccessful() and result.testsRun))
