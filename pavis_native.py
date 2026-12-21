"""Windows APIs that work without access to CIM."""
import ctypes as c
from ctypes import wintypes as w
import os
import platform
import shutil
import time

kernel = c.WinDLL("kernel32", use_last_error=True)


class Memory(c.Structure):
    _fields_ = [("length", w.DWORD), ("load", w.DWORD)] + [
        (name, c.c_ulonglong) for name in
        ("total", "free", "page_total", "page_free", "virtual_total", "virtual_free", "extended")
    ]


class Power(c.Structure):
    _fields_ = [(name, w.BYTE) for name in ("ac", "flags", "percent", "reserved")] + [
        ("lifetime", w.DWORD), ("full_lifetime", w.DWORD)
    ]


def checked(result):
    if not result:
        raise c.WinError(c.get_last_error())


def memory():
    result = Memory()
    result.length = c.sizeof(result)
    checked(kernel.GlobalMemoryStatusEx(c.byref(result)))
    return result


def cpu_time():
    idle, system, user = w.FILETIME(), w.FILETIME(), w.FILETIME()
    checked(kernel.GetSystemTimes(c.byref(idle), c.byref(system), c.byref(user)))
    return [(value.dwHighDateTime << 32) + value.dwLowDateTime for value in (idle, system, user)]


def collect_native(name):
    if name == "CPU":
        previous = cpu_time()
        samples = []
        for _ in range(2):
            time.sleep(0.8)
            current = cpu_time()
            idle, system, user = [after - before for before, after in zip(previous, current)]
            samples.append([round(100 * (1 - idle / (system + user)), 1)] if system + user else [])
            previous = current
        return {"samples": samples, "logical_processors": os.cpu_count(), "architecture": platform.machine()}
    if name == "RAM":
        first = memory()
        time.sleep(0.8)
        second = memory()
        return {"total_kib": second.total // 1024, "free_kib": second.free // 1024,
                "previous_free_kib": first.free // 1024,
                "commit_limit_bytes": second.page_total, "commit_available_bytes": second.page_free}
    if name == "Storage":
        volumes = []
        for drive in os.listdrives():
            if kernel.GetDriveTypeW(c.c_wchar_p(drive)) == 3:
                try:
                    usage = shutil.disk_usage(drive)
                    volumes.append({"DeviceID": drive, "Size": usage.total, "FreeSpace": usage.free})
                except OSError:
                    volumes.append({"DeviceID": drive, "Size": None, "FreeSpace": None})
        return {"volumes": volumes}
    if name == "Battery":
        power = Power()
        checked(kernel.GetSystemPowerStatus(c.byref(power)))
        flags = ["NoSystemBattery"] if power.flags != 255 and power.flags & 128 else []
        batteries = [] if flags or power.percent == 255 else [{"EstimatedChargeRemaining": power.percent}]
        return {"batteries": batteries, "ac": {0: "Offline", 1: "Online"}.get(power.ac, "Unknown"),
                "charge_flags": flags, "charging": bool(power.flags & 8) if power.flags != 255 else None}
    if name == "Windows":
        kernel.GetTickCount64.restype = c.c_ulonglong
        return {"edition": platform.platform(), "build": platform.version(),
                "uptime_seconds": kernel.GetTickCount64() // 1000, "pending_restart": None}
