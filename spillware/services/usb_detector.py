"""Module 8 (USB Detection): Windows removable drive and USBSTOR inspection via psutil & winreg."""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Any

import psutil

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


DRIVE_REMOVABLE = 2


def _get_win_drive_type(mountpoint: str) -> int | None:
    if sys.platform != "win32":
        return None
    try:
        return int(ctypes.windll.kernel32.GetDriveTypeW(str(mountpoint)))
    except Exception:
        return None


def _get_win_volume_label(mountpoint: str) -> str:
    if sys.platform != "win32":
        return ""
    try:
        vol_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            str(mountpoint),
            vol_buf,
            ctypes.sizeof(vol_buf),
            None,
            None,
            None,
            fs_buf,
            ctypes.sizeof(fs_buf),
        )
        if ok:
            return vol_buf.value.strip()
    except Exception:
        pass
    return ""


def read_winreg_usbstor_devices() -> tuple[list[dict[str, str]], str | None]:
    """
    Read Windows USBSTOR registry enumeration for USB storage metadata.
    Returns (devices_list, warning_or_error_note).
    """
    if winreg is None:
        return [], "winreg is only available on Windows."

    devices: list[dict[str, str]] = []
    reg_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as usbstor_key:
            num_classes = winreg.QueryInfoKey(usbstor_key)[0]
            for i in range(num_classes):
                class_name = winreg.EnumKey(usbstor_key, i)
                with winreg.OpenKey(usbstor_key, class_name) as class_key:
                    num_instances = winreg.QueryInfoKey(class_key)[0]
                    for j in range(num_instances):
                        serial = winreg.EnumKey(class_key, j)
                        friendly = class_name
                        with winreg.OpenKey(class_key, serial) as inst_key:
                            try:
                                val, _ = winreg.QueryValueEx(inst_key, "FriendlyName")
                                if val:
                                    friendly = str(val)
                            except FileNotFoundError:
                                pass
                        devices.append({
                            "class_id": class_name,
                            "serial_number": serial.split("&")[0],
                            "device_name": friendly,
                        })
        return devices, None
    except FileNotFoundError:
        return [], "No USBSTOR registry entries found yet on this Windows host."
    except PermissionError as exc:
        return [], f"Registry USBSTOR access restricted: {exc}"
    except OSError as exc:
        return [], f"Unable to query USBSTOR registry: {exc}"


def detect_connected_usb_drives() -> tuple[list[dict[str, Any]], list[str]]:
    """
    Detect currently mounted removable drives using psutil + Windows GetDriveTypeW + winreg.
    Never fabricates devices. Returns (connected_drives, notes).
    """
    notes: list[str] = []
    usbstor_entries, reg_note = read_winreg_usbstor_devices()
    if reg_note:
        notes.append(reg_note)

    drives: list[dict[str, Any]] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception as exc:
        return [], [f"psutil disk_partitions failed: {exc}"]

    for part in partitions:
        opts_lower = (part.opts or "").lower()
        win_type = _get_win_drive_type(part.mountpoint)
        is_removable = ("removable" in opts_lower) or (win_type == DRIVE_REMOVABLE)
        if not is_removable:
            continue

        total_bytes = None
        free_bytes = None
        try:
            usage = psutil.disk_usage(part.mountpoint)
            total_bytes = int(usage.total)
            free_bytes = int(usage.free)
        except OSError as exc:
            notes.append(f"Could not read capacity for {part.mountpoint}: {exc}")

        volume_label = _get_win_volume_label(part.mountpoint)
        matched_reg = usbstor_entries[-1] if usbstor_entries else None
        source = "psutil+winreg" if matched_reg else "psutil"

        drives.append({
            "drive_letter": os.path.normpath(part.mountpoint),
            "volume_label": volume_label or "Removable Volume",
            "device_name": matched_reg["device_name"] if matched_reg else f"Removable Drive ({part.fstype or 'Unknown FS'})",
            "serial_number": matched_reg["serial_number"] if matched_reg else "Unavailable (requires device-to-drive mapping)",
            "detection_source": source,
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
        })

    return drives, notes
