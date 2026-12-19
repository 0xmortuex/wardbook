"""Windows Service Control Manager host for the foreground coordinator."""
import os
import threading
import time

from .codec import Invalid
from .service import JOIN_SECONDS, describe, record_failure, serve

NAME = "WardbookAudit"
STOP_SECONDS = JOIN_SECONDS + 10  # serve() reports a forced component stop first


def dispatch(args):
    if os.name != "nt":
        raise Invalid("the SCM entry point requires Windows")
    import ctypes as ct
    from ctypes import wintypes as w

    class Status(ct.Structure):
        _fields_ = [(key, w.DWORD) for key in ("type", "state", "accepted", "exit_code", "specific",
                                                "checkpoint", "wait_hint")]

    service_main = ct.WINFUNCTYPE(None, w.DWORD, ct.POINTER(w.LPWSTR))
    control = ct.WINFUNCTYPE(w.DWORD, w.DWORD, w.DWORD, w.LPVOID, w.LPVOID)

    class Entry(ct.Structure):
        _fields_ = [("name", w.LPWSTR), ("callback", service_main)]

    scm = ct.WinDLL("advapi32", use_last_error=True)
    register = scm.RegisterServiceCtrlHandlerExW
    register.argtypes, register.restype = [w.LPCWSTR, control, w.LPVOID], w.HANDLE
    update = scm.SetServiceStatus
    update.argtypes, update.restype = [w.HANDLE, ct.POINTER(Status)], w.BOOL
    start = scm.StartServiceCtrlDispatcherW
    start.argtypes, start.restype = [ct.POINTER(Entry)], w.BOOL
    error = []

    @service_main
    def main(argc, argv):
        stop = threading.Event()
        done = threading.Event()
        asked = threading.Event()
        lock = threading.RLock()
        # SERVICE_WIN32_OWN_PROCESS; START_PENDING, STOP_PENDING, RUNNING, STOPPED
        status = Status(0x10, 2, 0, 0, 0, 0, 10000)

        def publish(state, code=0):
            with lock:
                status.state = state
                status.accepted = 5 if state == 4 else 0  # STOP and SHUTDOWN
                status.exit_code = code
                status.checkpoint = status.checkpoint + 1 if state in {2, 3} else 0
                status.wait_hint = 10000 if state in {2, 3} else 0
                if not update(handle, ct.byref(status)):
                    raise ct.WinError(ct.get_last_error())

        @control
        def handler(command, event_type, data, context):
            if command in {1, 5}:
                with lock:
                    asked.set()
                    stop.set()
                    if status.state != 1:
                        try:
                            publish(3)
                        except OSError as exc:
                            return exc.winerror
                return 0
            return 0 if command == 4 else 120

        def ready():
            with lock:
                if not stop.is_set():
                    publish(4)

        def worker():
            try:
                serve(args, stop, ready=ready)
            except Exception as exc:
                error.append(describe(exc))
            finally:
                done.set()

        handle = register(NAME, handler, None)
        if not handle:
            error.append("RegisterServiceCtrlHandlerExW")
            return
        thread = threading.Thread(target=worker, name="wardbook-coordinator", daemon=True)
        requested = None
        try:
            publish(2)
            thread.start()
            while not done.wait(2):
                if stop.is_set():
                    requested = requested or time.monotonic()
                    if time.monotonic() - requested > STOP_SECONDS:
                        error.append(f"forced stop: coordinator still running after {STOP_SECONDS} s")
                        break
                with lock:
                    if status.state in {2, 3}:
                        publish(status.state)
        except Exception as exc:
            error.append(describe(exc))
        finally:
            stop.set()
            thread.join(STOP_SECONDS if requested is None else 0)
            if thread.is_alive() and not error:
                error.append(f"forced stop: coordinator still running after {STOP_SECONDS} s")
            if error:
                try:
                    record_failure(args.journal, "; ".join(error))
                except OSError as exc:
                    error.append("status not written: " + describe(exc))
            # A nonzero exit lets the configured SCM failure actions restart the service. A requested stop
            # that had to be forced is recorded in the status file but does not trigger a restart.
            publish(1, 1064 if error and not asked.is_set() else 0)

    table = (Entry * 2)(Entry(NAME, main), Entry())
    if not start(table):
        raise ct.WinError(ct.get_last_error())
    if error:
        raise Invalid("Windows service failed: " + ", ".join(error))
    return {"service": NAME, "phase": "stopped"}
