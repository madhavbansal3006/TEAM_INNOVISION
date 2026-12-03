"""Record what was tested. It never records the computer's name, user or paths."""
import hashlib
import os
import platform
import subprocess
import sys
from pathlib import Path

COMPONENT = Path(__file__).resolve().parents[1]
CODE = ("circuit_component3", "component3_io", "component3_cli", "component3_bench")


def _ask(*command) -> str:
    """Run a read-only system command, or return '' if it is not available."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def cpu_name() -> str:
    if sys.platform == "darwin":
        return _ask("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").strip()
    try:
        lines = Path("/proc/cpuinfo").read_text().splitlines()
    except OSError:
        return ""
    return next((x.split(":", 1)[1].strip() for x in lines
                 if x.startswith(("model name", "Model"))), "")


def power() -> dict:
    """Battery or Low Power Mode can slow a computer, so always record them."""
    source, low = "unknown", "unknown"
    if sys.platform == "darwin":
        text = _ask("/usr/bin/pmset", "-g", "batt")
        source = "battery" if "Battery Power" in text else \
            "mains" if "AC Power" in text else "unknown"
        for line in _ask("/usr/bin/pmset", "-g").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("lowpowermode", "powermode"):
                low = "on" if parts[1] == "1" else "off"
    return {"source": source, "low_power_mode": low}


def load_average() -> list:
    """Average number of busy or waiting tasks over the last 1, 5 and 15 minutes."""
    return [round(x, 2) for x in os.getloadavg()]


def code_sha256() -> str:
    """One checksum for all the Component 3 code that was measured."""
    digest = hashlib.sha256()
    files = [COMPONENT / "c3.py", COMPONENT / "benchmark.py"]
    for folder in CODE:
        files += (COMPONENT / folder).glob("*.py")
    for path in sorted(files):
        digest.update(path.relative_to(COMPONENT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def describe(baseline) -> dict:
    try:
        memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (OSError, ValueError):
        memory = 0
    return {"system": platform.system(), "release": platform.release(),
            "macos_version": platform.mac_ver()[0], "machine": platform.machine(),
            "cpu": cpu_name(), "logical_cores": os.cpu_count(),
            "memory_gb": round(memory / 1e9, 1), "power_at_start": power(),
            "load_average_at_start": load_average(),
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "python_compiler": platform.python_compiler(),
            "component3_code_sha256": code_sha256(),
            "model_profile": dict(baseline.profile)}
