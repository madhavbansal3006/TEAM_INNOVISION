"""Safe use of standard input, output and error.

Standard output has ONLY JSON lines. Standard error has text for people.
"""
import fcntl
import os
import select
import stat
import sys

from circuit_component3.loader import PROJECT_ROOT
from component3_io.paths import OUTPUT_FOLDER, PathRefused, check_not_dataset, is_inside


def path_of(fd: int) -> str:
    """The path of an open file. Raises an error if it cannot be found."""
    if hasattr(fcntl, "F_GETPATH"):  # macOS
        return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0")[0])
    return os.readlink(f"/proc/self/fd/{fd}")  # Linux


def check_output_stream(fd: int) -> None:
    """Refuse to write to protected files, such as after ">> reports/file".

    With ">", the shell may already have emptied the file before we can check.
    """
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        return
    try:
        path = path_of(fd)
    except (OSError, ValueError) as err:
        raise PathRefused("The output file's location could not be checked.") from err
    if info.st_nlink != 1:
        raise PathRefused("The output file has more than one name, or was deleted, so its "
                          "location cannot be checked.")
    real = check_not_dataset(path)
    if is_inside(real, (str(PROJECT_ROOT),)) and not is_inside(real, (OUTPUT_FOLDER,)):
        raise PathRefused("Inside the project, output can be saved only in "
                          "component3/output/.")


def write_all(fd: int, data: bytes) -> None:
    """Write everything, or raise an error. Waits if the reader is slow.

    It does not use Python's own buffer, so an error is seen immediately and a
    broken pipe cannot cause another error when Python exits.
    """
    remaining = memoryview(data)
    while remaining:
        try:
            written = os.write(fd, remaining)
        except BlockingIOError:
            select.select([], [fd], [])
            continue
        if written <= 0:
            raise OSError("nothing was written")
        remaining = remaining[written:]


def say(text: str) -> None:
    """Write one line to standard error, with control characters replaced.

    This stops a path or message from changing the terminal. A standard error
    failure is ignored: exit codes and events still show what happened.
    """
    clean = "".join(c if c.isprintable() else "?" for c in text)
    try:
        write_all(2, (clean + "\n").encode("utf-8", "backslashreplace"))
    except (OSError, ValueError):
        pass


def flush_python_streams() -> None:
    """Show any argparse text before we write directly to the same stream."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None:
                stream.flush()
        except (OSError, ValueError):
            pass
