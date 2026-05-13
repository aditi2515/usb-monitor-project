import time
import threading

from device_manager import DeviceManager
from file_audit import FileAudit
from logger import get_logger


def main():
    logger = get_logger()
    try:
        manager = DeviceManager()
    except RuntimeError as exc:
        logger.error(str(exc))
        return

    audit = FileAudit(logger)

    logger.info("Starting USB security monitor and audit service.")

    stop_event = threading.Event()

    def monitor_loop():
        while not stop_event.is_set():
            manager.poll_devices()
            usb_roots = manager.get_connected_usb_roots()
            if usb_roots:
                audit.scan_usb_volumes(usb_roots)
            else:
                audit.clear_missing_volumes()
            time.sleep(2)

    monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
    monitor_thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Stopping USB monitor service.")
        stop_event.set()
        monitor_thread.join(timeout=5)
        audit.save_audit_report()
        logger.info("USB audit report generated.")


if __name__ == "__main__":
    main()
