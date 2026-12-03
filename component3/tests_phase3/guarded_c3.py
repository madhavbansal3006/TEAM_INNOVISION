"""Start the real CLI with the verifier's safety guards INSIDE this process.

The guards protect only the process they run in, so each tested CLI process needs
its own. If anything is blocked, the process exits with code 99. Usage:
guarded_c3.py [c3.py arguments]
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
script = os.path.join(COMPONENT, "c3.py")
sys.argv = [script, *sys.argv[1:]]
try:
    runpy.run_path(script, run_name="__main__")
finally:
    if p2.p1.blocked:
        os.write(2, f"GUARD BLOCKED: {p2.p1.blocked}\n".encode())
        os._exit(99)
