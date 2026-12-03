"""Run the real benchmark with the verifier's safety guards INSIDE its process.

If anything is blocked, the process exits with code 99. The benchmark starts CLI
processes without these guards, but they use only made-up traffic in temporary
folders.
"""
import os
import runpy
import sys

sys.dont_write_bytecode = True
COMPONENT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.append(COMPONENT)

import verify_phase2 as p2  # noqa: E402

sys.addaudithook(p2.p1.guard)
sys.addaudithook(p2.case_guard)
script = os.path.join(COMPONENT, "benchmark.py")
sys.argv = [script, *sys.argv[1:]]
try:
    runpy.run_path(script, run_name="__main__")
finally:
    if p2.p1.blocked:
        os.write(2, f"GUARD BLOCKED: {p2.p1.blocked}\n".encode())
        os._exit(99)
