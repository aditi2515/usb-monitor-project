import os
import re
import subprocess

try:
    import wmi
except ImportError:
    wmi = None

from logger import get_logger

ALLOWLIST_FILE = "allowlist.txt"
BLOCKLIST_FILE = "blocklist.txt"

DEVICE_ID_PATTERN = re.compile(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", re.IGNORECASE)
SERIAL_PATTERN = re.compile(r"\\([^\\]+)$")


class DeviceManager:
    def __init__(self, allowlist_path=ALLOWLIST_FILE, blocklist_path=BLOCKLIST_FILE):
        self.logger = get_logger()
        if wmi is None:
            raise RuntimeError(
                "The 'wmi' Python package is required for USB monitoring. Install it with 'pip install wmi'."
            )
        self.wmi = wmi.WMI()
        self.allowlist = self._load_list(allowlist_path)
        self.blocklist = self._load_list(blocklist_path)
        self.previous_devices = {}
        self.seen_fingerprints = {}

    def _load_list(self, path):
        items = set()
        if not os.path.exists(path):
            return items

        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                item = line.strip()
                if not item or item.startswith("#"):
                    continue
                items.add(item.upper())
        return items

    def _normalize_device_id(self, device_id):
        return device_id.strip().upper()

    def _parse_fingerprint(self, pnp_device_id):
        normalized = self._normalize_device_id(pnp_device_id)
        vid_match = DEVICE_ID_PATTERN.search(normalized)
        serial = None
        if vid_match:
            vid = vid_match.group(1)
            pid = vid_match.group(2)
        else:
            vid, pid = None, None

        serial_match = SERIAL_PATTERN.search(normalized)
        if serial_match:
            serial = serial_match.group(1)

        return {
            "raw": normalized,
            "vid": vid,
            "pid": pid,
            "serial": serial,
            "fingerprint": f"{vid}:{pid}:{serial}" if vid and pid else normalized,
        }

    def _is_allowed(self, device_id):
        return self._normalize_device_id(device_id) in self.allowlist

    def _is_blocked(self, device_id):
        return self._normalize_device_id(device_id) in self.blocklist

    def _is_suspicious(self, fingerprint):
        if not fingerprint["vid"] or not fingerprint["pid"]:
            return True

        key = (fingerprint["vid"], fingerprint["pid"])
        previous_serials = self.seen_fingerprints.get(key, set())
        if fingerprint["serial"] and previous_serials and fingerprint["serial"] not in previous_serials:
            return True
        return False

    def _record_fingerprint(self, fingerprint):
        key = (fingerprint["vid"], fingerprint["pid"])
        self.seen_fingerprints.setdefault(key, set()).add(fingerprint["serial"] or "UNKNOWN")

    def _disable_usb_device(self, pnp_device_id):
        self.logger.warning("Attempting to auto-disable USB device: %s", pnp_device_id)
        try:
            subprocess.run([
                "pnputil",
                "/disable-device",
                pnp_device_id,
            ], check=True, capture_output=True, text=True)
            self.logger.warning("Auto-block command sent for %s", pnp_device_id)
        except FileNotFoundError:
            self.logger.error("pnputil not available. Cannot auto-disable USB device.")
        except subprocess.CalledProcessError as exc:
            self.logger.error(
                "Auto-disable command failed for %s: %s",
                pnp_device_id,
                exc.stderr.strip() if exc.stderr else exc,
            )

    def _build_device_info(self, disk_drive):
        fingerprint = self._parse_fingerprint(disk_drive.PNPDeviceID)
        drive_letters = []
        try:
            for partition in disk_drive.associators("Win32_DiskDriveToDiskPartition"):
                try:
                    for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                        drive_letters.append(logical_disk.DeviceID)
                except Exception:
                    pass
        except Exception:
            pass

        return {
            "description": getattr(disk_drive, "Model", disk_drive.Caption or "USB Device"),
            "device_id": self._normalize_device_id(disk_drive.PNPDeviceID),
            "vendor_id": fingerprint["vid"],
            "product_id": fingerprint["pid"],
            "serial": fingerprint["serial"],
            "fingerprint": fingerprint["fingerprint"],
            "drive_letters": drive_letters,
        }

    def get_connected_usb_roots(self):
        roots = []
        try:
            for disk_drive in self.wmi.Win32_DiskDrive(InterfaceType="USB"):
                try:
                    info = self._build_device_info(disk_drive)
                    roots.extend(info["drive_letters"])
                except Exception as exc:
                    self.logger.debug("Error processing disk drive: %s", exc)
        except Exception as exc:
            self.logger.debug("WMI query failed for USB drives: %s", exc)
        return roots

    def poll_devices(self):
        current_devices = {}
        try:
            for disk_drive in self.wmi.Win32_DiskDrive(InterfaceType="USB"):
                try:
                    info = self._build_device_info(disk_drive)
                    current_devices[info["device_id"]] = info
                except Exception as exc:
                    self.logger.debug("Error processing disk drive: %s", exc)
        except Exception as exc:
            self.logger.debug("WMI query failed for USB drives: %s", exc)

        connected_ids = set(current_devices)
        previous_ids = set(self.previous_devices)

        added = connected_ids - previous_ids
        removed = previous_ids - connected_ids

        for device_id in added:
            self._handle_device_connected(current_devices[device_id])

        for device_id in removed:
            self.logger.info(
                "USB device removed: %s",
                self.previous_devices[device_id].get("description", device_id),
            )

        self.previous_devices = current_devices

    def _handle_device_connected(self, device_info):
        self.logger.info(
            "USB device connected: %s [%s] serial=%s drives=%s",
            device_info["description"],
            device_info["device_id"],
            device_info["serial"],
            ",".join(device_info["drive_letters"]),
        )

        device_id = device_info["device_id"]
        if self._is_blocked(device_id):
            self.logger.warning("Blocked USB device detected: %s", device_id)
            self._disable_usb_device(device_id)
            return

        if self._is_allowed(device_id):
            self.logger.info("USB device is explicitly allowlisted: %s", device_id)
            self._record_fingerprint(self._parse_fingerprint(device_id))
            return

        fingerprint = self._parse_fingerprint(device_id)
        if self._is_suspicious(fingerprint):
            self.logger.warning(
                "Suspicious USB device detected: %s product=%s:%s serial=%s",
                device_id,
                fingerprint["vid"],
                fingerprint["pid"],
                fingerprint["serial"],
            )
            self._disable_usb_device(device_id)
        else:
            self.logger.warning("Unauthorized USB device detected: %s", device_id)

        self._record_fingerprint(fingerprint)
