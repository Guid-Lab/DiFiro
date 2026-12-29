"""Cleanup for Wine trials and temporary build trees.

Every dev script that creates a temporary directory or starts Wine registers
it here. On normal exit, on an exception, on sys.exit and on SIGINT, SIGTERM
or SIGHUP, the Wine session of the prefix is closed first (wineserver -k),
the script checks that no process of that prefix is left, and only then
removes the directories. DIFIRO_KEEP_TMP=1 keeps the directories for
debugging; the Wine session is still closed. DIFIRO_WINE_WAIT sets how long
to wait for Wine to stop before SIGKILL (default 10 s).

Command line, for the shell scripts:
    python3 -B dev/cleanup.py close PREFIX          close Wine, check processes
    python3 -B dev/cleanup.py remove PREFIX [DIR..]  close Wine, remove DIRs
PREFIX "-" means no Wine prefix (only remove DIRs).
Exit code 0 = clean, 1 = processes left or a directory could not be removed.
"""
import atexit
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

KEEP = os.environ.get("DIFIRO_KEEP_TMP") == "1"
# Seconds to wait for Wine to stop after wineserver -k before SIGKILL.
WAIT = float(os.environ.get("DIFIRO_WINE_WAIT", "10"))


def _environ(pid):
    try:
        return Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return []


def _ancestors():
    """This process and its parents: a shell started with WINEPREFIX is not Wine."""
    pids, pid = set(), os.getpid()
    while pid > 1 and pid not in pids:
        pids.add(pid)
        try:
            pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            break
    return pids


def wine_processes(prefix):
    """PIDs of this user's processes started with WINEPREFIX=prefix.

    The calling process and its ancestors are never included.
    """
    want = b"WINEPREFIX=" + os.fsencode(str(prefix))
    uid = os.getuid()
    skip = _ancestors()
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) in skip:
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
        except OSError:
            continue
        if want in _environ(entry.name):
            found.append(int(entry.name))
    return sorted(found)


def close_wine(prefix, timeout=None):
    """Stop the Wine session of prefix. Returns the PIDs that had to be killed.

    Raises RuntimeError when a process of the prefix survives SIGKILL.
    """
    prefix = str(prefix)
    if timeout is None:
        timeout = WAIT
    if not Path(prefix).is_dir():
        return []
    env = dict(os.environ, WINEPREFIX=prefix)
    try:
        subprocess.run(["wineserver", "-k"], env=env, timeout=timeout,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass
    deadline = time.monotonic() + timeout
    left = wine_processes(prefix)
    while left and time.monotonic() < deadline:
        time.sleep(0.2)
        left = wine_processes(prefix)
    forced = list(left)
    for pid in forced:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 5
    while left and time.monotonic() < deadline:
        time.sleep(0.1)
        left = [p for p in wine_processes(prefix) if Path(f"/proc/{p}").exists()]
    if left:
        raise RuntimeError(f"Wine processes still running for {prefix}: {left}")
    if forced:
        print(f"cleanup: killed Wine processes {forced} of {prefix}", file=sys.stderr)
    return forced


def remove_tree(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return
    if Path.cwd().resolve() == path.resolve() or path.resolve() in Path.cwd().resolve().parents:
        os.chdir(path.resolve().parent)
    for p in [path, *path.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            try:
                p.chmod(p.stat().st_mode | 0o700)
            except OSError:
                pass
    shutil.rmtree(path)


class Registry:
    """Directories and Wine prefixes to clean when the process ends."""

    def __init__(self):
        self.prefixes = []
        self.paths = []
        self.done = False

    def run(self):
        if self.done:
            return 0
        self.done = True
        rc = 0
        for prefix in reversed(self.prefixes):
            try:
                close_wine(prefix)
            except RuntimeError as error:
                print("cleanup:", error, file=sys.stderr)
                rc = 1
        if KEEP:
            for path in self.paths:
                print("cleanup: kept", path, file=sys.stderr)
            return rc
        if rc:
            # Never delete a prefix or its files while Wine may still use them.
            print("cleanup: directories kept because Wine is still running", file=sys.stderr)
            return rc
        for path in reversed(self.paths):
            try:
                remove_tree(path)
            except OSError as error:
                print("cleanup: cannot remove", path, error, file=sys.stderr)
                rc = 1
        return rc


_registry = None


def _signal_exit(signum, frame):
    raise SystemExit(128 + signum)


def _registry_installed():
    global _registry
    if _registry is None:
        _registry = Registry()
        atexit.register(_at_exit)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(sig) in (signal.SIG_DFL, None):
                signal.signal(sig, _signal_exit)
    return _registry


def _at_exit():
    if _registry is not None and _registry.run():
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(1)


def wine_prefix(prefix):
    """Close the Wine session of prefix when the process ends."""
    _registry_installed().prefixes.append(str(prefix))
    return prefix


def temporary_directory(parent=None, prefix="tmp-", wine=None):
    """mkdtemp removed at exit; with wine=PREFIX, Wine is closed before removal."""
    import tempfile
    registry = _registry_installed()
    if wine is not None:
        registry.prefixes.append(str(wine))
    path = Path(tempfile.mkdtemp(dir=parent, prefix=prefix))
    registry.paths.append(path)
    return path


def main(argv):
    if len(argv) < 2 or argv[0] not in ("close", "remove"):
        print(__doc__, file=sys.stderr)
        return 2
    registry = Registry()
    if argv[1] != "-":
        registry.prefixes.append(argv[1])
    if argv[0] == "remove":
        registry.paths.extend(Path(p) for p in argv[2:] if p)
    return registry.run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
