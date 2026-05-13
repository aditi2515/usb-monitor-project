import os
import json
import hashlib
import getpass
from datetime import datetime

class FileAudit:
    def __init__(self, logger, scan_interval=5, large_file_threshold=100 * 1024 * 1024):
        self.logger = logger
        self.scan_interval = scan_interval
        self.large_file_threshold = large_file_threshold
        self.volume_state = {}
        self.events = []
        self.active_volumes = set()

    def _hash_file(self, path):
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(8192)
                    if not chunk:
                        break
                    digest.update(chunk)
        except OSError:
            return None
        return digest.hexdigest()

    def _collect_volume_snapshot(self, root_path):
        snapshot = {}
        for dirpath, _, filenames in os.walk(root_path):
            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                try:
                    stat = os.stat(file_path)
                except OSError:
                    continue

                snapshot[file_path] = {
                    "size": stat.st_size,
                    "modified": stat.st_mtime,
                }
        return snapshot

    def _record_event(self, event_type, file_path, details=None):
        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": event_type,
            "file_path": file_path,
            "details": details or {},
            "user": getpass.getuser(),
        }
        self.events.append(event)
        self.logger.info("FILE_AUDIT %s %s %s", event_type, file_path, json.dumps(details or {}))

    def scan_usb_volumes(self, roots):
        current_roots = {root.upper() for root in roots if os.path.exists(root)}
        self.active_volumes = current_roots

        for root in current_roots:
            if root not in self.volume_state:
                self.volume_state[root] = self._collect_volume_snapshot(root)
                self.logger.info("Started auditing USB volume: %s", root)
                continue

            previous_snapshot = self.volume_state[root]
            current_snapshot = self._collect_volume_snapshot(root)

            deleted = set(previous_snapshot) - set(current_snapshot)
            created = set(current_snapshot) - set(previous_snapshot)
            changed = [path for path in set(current_snapshot) & set(previous_snapshot)
                       if current_snapshot[path]["modified"] != previous_snapshot[path]["modified"]
                       or current_snapshot[path]["size"] != previous_snapshot[path]["size"]]

            for file_path in created:
                size = current_snapshot[file_path]["size"]
                self._record_event("created", file_path, {"size": size})
                if size >= self.large_file_threshold:
                    self._record_event("large_file", file_path, {"size": size})

            for file_path in changed:
                self._record_event("modified", file_path, {
                    "old_size": previous_snapshot[file_path]["size"],
                    "new_size": current_snapshot[file_path]["size"],
                })

            for file_path in deleted:
                self._record_event("deleted", file_path)

            self.volume_state[root] = current_snapshot

    def clear_missing_volumes(self):
        removed_roots = [root for root in self.volume_state if root not in self.active_volumes]
        for root in removed_roots:
            self.logger.info("Stopped auditing removed USB volume: %s", root)
            del self.volume_state[root]

    def save_audit_report(self):
        report = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "event_count": len(self.events),
            "events": self.events,
        }
        with open("usb_audit_report.txt", "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
        self.logger.info("Saved USB audit report: usb_audit_report.txt")
