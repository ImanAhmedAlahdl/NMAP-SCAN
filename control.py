import threading

_lock = threading.Lock()
_cancelled = set()
_procs = {}   # scan_id -> list of running processes


class ScanCancelled(Exception):
    """Raised when the user stops a scan."""


def _kill(proc):
    try:
        proc.kill()
    except Exception:
        pass


def register(scan_id, proc):
    if scan_id is None:
        return
    with _lock:
        _procs.setdefault(scan_id, []).append(proc)
        if scan_id in _cancelled:      # stop was pressed before the process started
            _kill(proc)


def unregister(scan_id, proc):
    if scan_id is None:
        return
    with _lock:
        procs = _procs.get(scan_id, [])
        if proc in procs:
            procs.remove(proc)


def cancel(scan_id):
    with _lock:
        _cancelled.add(scan_id)
        for p in list(_procs.get(scan_id, [])):
            _kill(p)


def is_cancelled(scan_id):
    with _lock:
        return scan_id in _cancelled


def clear(scan_id):
    with _lock:
        _cancelled.discard(scan_id)
        _procs.pop(scan_id, None)