"""Keep user-chosen paths away from datasets and protected project files.

Names alone are not enough. On most Macs, ROAD/x opens road/x, and realpath does
not correct the difference. So these checks also compare folder identity (device
and inode). Hard links hide a file's other names, so input files with more than
one name are refused.

This prevents mistakes. It cannot recognise a COPY of a dataset file, and it is
not a defence against someone who can change files while a check is running.
"""
import os
import stat
import unicodedata

from circuit_component3.loader import PROJECT_ROOT

DATASET_FOLDERS = tuple(str(PROJECT_ROOT / name) for name in
                        ("road", "SynCAN-master", "9) Car-Hacking Dataset"))
OUTPUT_FOLDER = str(PROJECT_ROOT / "component3" / "output")


class PathRefused(Exception):
    """A path is not allowed. The file was not opened."""


def _identity(path: str):
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _plain(path: str) -> str:
    return unicodedata.normalize("NFC", path).casefold()


def is_inside(real_path: str, folders) -> bool:
    """True if real_path is, or is inside, one of the folders.

    Name checks come first. Identity checks then go from the top folder down and
    stop at the first match, so nothing deeper in a dataset folder is examined.
    """
    name = _plain(real_path)
    for folder in folders:
        target = _plain(os.path.realpath(folder))
        if name == target or name.startswith(target.rstrip(os.sep) + os.sep):
            return True
    identities = {i for i in map(_identity, folders) if i is not None}
    current = os.sep
    parts = [p for p in real_path.split(os.sep) if p]
    for part in [""] + parts:
        current = os.path.join(current, part) if part else current
        if _identity(current) in identities:
            return True
    return False


def _real(path) -> str:
    if not isinstance(path, (str, os.PathLike)):
        raise TypeError("path must be text or a path object")
    text = os.fspath(path)
    if not isinstance(text, str) or not text or "\0" in text:
        raise PathRefused("The path is empty or invalid.")
    return os.path.realpath(text)


def check_not_dataset(path) -> str:
    """Return the real path, or refuse it before any file is opened."""
    real = _real(path)
    if is_inside(real, DATASET_FOLDERS):
        raise PathRefused("Dataset files cannot be opened by path. Use an approved "
                          "development log ID instead.")
    return real


def open_regular_input(path) -> int:
    """Open a normal file for reading and return its file descriptor."""
    real = check_not_dataset(path)
    before = os.stat(real)
    _check_regular(before)
    fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
    try:
        after = os.fstat(fd)
        _check_regular(after)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise PathRefused("The input file changed while it was being opened.")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_regular(info) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise PathRefused("The input must be a normal file.")
    if info.st_nlink != 1:
        raise PathRefused("The input file has more than one name (hard links), so its "
                          "source cannot be checked.")


def check_stream(fd: int) -> None:
    """Accept pipes, sockets and terminals, but not redirected files.

    The shell opens a redirected file ("< file") before our path checks can run.
    """
    mode = os.fstat(fd).st_mode
    if not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISCHR(mode)):
        raise PathRefused("Files cannot be redirected to standard input. Open the "
                          "recording by path, so that it can be checked.")


def prepare_output_folder(path) -> str:
    """Check and create an output folder.

    Inside the project, only component3/output/ is allowed. This protects the
    frozen evidence, datasets and source code.
    """
    real = _check_output(path)
    os.makedirs(real, mode=0o700, exist_ok=True)
    if _check_output(real) != real or not os.path.isdir(real):
        raise PathRefused("The output folder changed while it was being created.")
    return real


def _check_output(path) -> str:
    real = check_not_dataset(path)
    if is_inside(real, (str(PROJECT_ROOT),)):
        allowed = os.path.realpath(str(PROJECT_ROOT)) + \
            OUTPUT_FOLDER[len(str(PROJECT_ROOT)):]
        if real != allowed and not real.startswith(allowed + os.sep):
            raise PathRefused("Inside the project, event logs can be saved only in "
                              "component3/output/.")
    return real
