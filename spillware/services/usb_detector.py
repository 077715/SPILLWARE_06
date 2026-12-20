"""Module 8 (USB Detection): Windows removable drive and USBSTOR inspection via psutil & winreg."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import sys
from typing import Any

import psutil

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


DRIVE_REMOVABLE = 2
BUS_TYPE_USB = 7
_IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400


class _STORAGE_PROPERTY_QUERY(ctypes.Structure):
    _fields_ = [
        ("PropertyId", ctypes.c_uint32),
        ("QueryType", ctypes.c_uint32),
        ("AdditionalParameters", ctypes.c_byte * 1),
    ]


class _STORAGE_DEVICE_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Version", ctypes.c_uint32),
        ("Size", ctypes.c_uint32),
        ("DeviceType", ctypes.c_ubyte),
        ("DeviceTypeModifier", ctypes.c_ubyte),
        ("RemovableMedia", ctypes.c_ubyte),
        ("CommandQueueing", ctypes.c_ubyte),
        ("VendorIdOffset", ctypes.c_uint32),
        ("ProductIdOffset", ctypes.c_uint32),
        ("ProductRevisionOffset", ctypes.c_uint32),
        ("SerialNumberOffset", ctypes.c_uint32),
        ("BusType", ctypes.c_uint32),
        ("RawPropertiesLength", ctypes.c_uint32),
        ("RawDeviceProperties", ctypes.c_byte * 512),
    ]


def _is_usb_bus_drive(mountpoint: str) -> bool:
    """Return True if the Windows volume sits on a USB bus (catches external USB SSD/HDD too)."""
    if sys.platform != "win32":
        return False
    drive = os.path.normpath(str(mountpoint)).rstrip("\\")
    if len(drive) != 2 or drive[1] != ":":
        return False
    try:
        k32 = ctypes.windll.kernel32
        handle = k32.CreateFileW(f"\\\\.\\{drive}", 0, 0x3, None, 3, 0, None)
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            return False
        try:
            query = _STORAGE_PROPERTY_QUERY(0, 0)
            desc = _STORAGE_DEVICE_DESCRIPTOR()
            bytes_ret = wintypes.DWORD(0)
            ok = k32.DeviceIoControl(
                handle,
                _IOCTL_STORAGE_QUERY_PROPERTY,
                ctypes.byref(query),
                ctypes.sizeof(query),
                ctypes.byref(desc),
                ctypes.sizeof(desc),
                ctypes.byref(bytes_ret),
                None,
            )
            return bool(ok) and int(desc.BusType) == BUS_TYPE_USB
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return False


def _has_present_wpd_mtp_device() -> bool:
    """Return True if a Windows Portable Device (e.g., phone in MTP mode) is attached."""
    if sys.platform != "win32":
        return False
    try:
        cfg = ctypes.windll.cfgmgr32
        sz = wintypes.ULONG(0)
        # CM_GETIDLIST_FILTER_CLASS (0x200) | CM_GETIDLIST_FILTER_PRESENT (0x100)
        res = cfg.CM_Get_Device_ID_List_SizeW(ctypes.byref(sz), "WPD", 0x300)
        return res == 0 and int(sz.value) > 2
    except Exception:
        return False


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
        is_removable = (
            ("removable" in opts_lower)
            or (win_type == DRIVE_REMOVABLE)
            or _is_usb_bus_drive(part.mountpoint)
        )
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

    if not drives and _has_present_wpd_mtp_device():
        notes.append(
            "A phone / MTP device is plugged in without a Windows drive letter. "
            "Windows does not give MTP phones a drive letter (like G:\\), so CopyTrace SHA-256 scanning requires a USB flash drive or external USB disk."
        )

    return drives, notes
