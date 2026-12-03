#!/usr/bin/env python3
"""Run the ML unit tests.  Usage:  .venv-ml/bin/python -I ml/run_tests.py"""
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "src")]
suite = unittest.defaultTestLoader.discover(os.path.join(HERE, "tests"))
result = unittest.TextTestRunner(verbosity=1).run(suite)
sys.exit(not (result.wasSuccessful() and result.testsRun))
