"""The first code to run. It imports only os and sys, on purpose.

If standard output is closed, the next file opened gets its number (1), and
events could then be written into that file. This can happen during imports:
Python's random module keeps /dev/urandom open. So closed streams must be filled
before anything else is imported.
"""
import os
import sys

OUTPUT_REFUSED = 6  # the same value as in main.py; a test compares them


def fill_closed_streams() -> frozenset:
    """Put /dev/null in place of each closed stream, and return their numbers.

    If another file has already taken a closed stream's number, leave it alone.
    The CLI never uses input or output streams listed here as closed. But it does
    write status to standard error, so if number 2 was taken, stop immediately.
    """
    closed = set()
    for fd, stream in ((0, sys.stdin), (1, sys.stdout), (2, sys.stderr)):
        try:
            os.fstat(fd)
        except OSError:
            closed.add(fd)
            opened = os.open(os.devnull, os.O_RDWR)  # takes the lowest free number
            if opened != fd:
                os.dup2(opened, fd)
                os.close(opened)
        else:
            if stream is None:
                if fd == 2:
                    sys.exit(OUTPUT_REFUSED)  # without writing an error message
                closed.add(fd)
    return frozenset(closed)
