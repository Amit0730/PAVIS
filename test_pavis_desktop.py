import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch
import subprocess

from pavis_core import LIMITS, ScanBusy, analyze, explain, history, scan, scan_lock, status_for
from pavis_guidance import troubleshooting
from pavis_probes import local_thermal_sensors


class DiagnosticsTests(unittest.TestCase):
    def test_cpu_spike_and_sustained_pressure(self):
        self.assertEqual(analyze("CPU", {"samples": [[99], [20]]}, LIMITS), [])
        findings = analyze("CPU", {"samples": [[99], [91]]}, LIMITS)
        self.assertEqual(findings[0]["code"], "cpu-load")
        values = {"total_kib": 100, "previous_free_kib": 5, "free_kib": 4}
        self.assertEqual(analyze("RAM", values, LIMITS)[0]["code"], "ram-pressure")

    def test_storage_and_sensor_status(self):
        volumes = {"volumes": [{"DeviceID": "C:", "Size": 100 * 1024**3, "FreeSpace": 1024**3}]}
        self.assertEqual(analyze("Storage", volumes, LIMITS)[0]["code"], "disk-space-C:")
        self.assertEqual(status_for("Temperature", {"cpu": {"status": "UNSUPPORTED"}}, []), "UNKNOWN")
        self.assertEqual(status_for("Battery", {"charge_flags": "NoSystemBattery"}, []), "NOT_APPLICABLE")

    def test_thermal_sources_are_reported_separately(self):
        package = {"Name": "CPU Package", "SensorType": "Temperature", "Value": 63.4}
        fan = {"Name": "CPU Fan", "SensorType": "Fan", "Value": 0}
        board = {"Name": "System", "SensorType": "Temperature", "Value": 42}
        invalid = {"Name": "GPU Fan", "SensorType": "Fan", "Value": float("nan")}
        readings = local_thermal_sensors({"status": "AVAILABLE", "data": [package, fan, board, invalid]})
        self.assertEqual(readings["cpu"]["data"][0]["value"], 63.4)
        self.assertEqual(len(readings["fan"]["data"]), 1)
        readings["nvidia"] = {"status": "AVAILABLE", "data": [{"name": "RTX", "temperature.gpu": "50.37", "fan.speed": "55"}]}
        text = troubleshooting({"module": "Temperature", "status": "UNKNOWN", "data": readings, "findings": []})
        self.assertIn("63.4 °C", text)
        self.assertIn("0 RPM", text)
        self.assertIn("50.37 °C", text)
        self.assertNotIn("55 RPM", text)
        self.assertIn("Storage temperature: unavailable", text)
        only_board = local_thermal_sensors({"status": "AVAILABLE", "data": board})
        self.assertEqual(only_board["cpu"]["status"], "UNAVAILABLE")

    def test_optional_probe_rows_accept_single_objects(self):
        device = {"HealthStatus": "Warning"}
        capacity = {"InstanceName": "Battery0", "DesignedCapacity": 60000}
        charged = {"InstanceName": "Battery0", "FullChargedCapacity": 48000}
        profile = {"Name": "Public", "Enabled": False}
        for wrap in (lambda row: row, lambda row: [row]):
            with self.subTest(wrap=wrap):
                storage = {"volumes": [], "devices": {"data": wrap(device)}}
                self.assertEqual(analyze("Storage", storage, LIMITS)[0]["code"], "disk-health")
                battery = {"batteries": [], "design": {"data": wrap(capacity)}, "full": {"data": wrap(charged)}}
                self.assertEqual(analyze("Battery", battery, LIMITS), [])
                self.assertEqual(battery["wear_percent"], [{"instance": "Battery0", "wear": 20.0}])
                security = {"firewall": {"data": wrap(profile)}}
                self.assertEqual(analyze("Security", security, LIMITS)[0]["code"], "firewall-off")

    def test_partial_scan_and_history_retention(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("pavis_core.PROBES", {"CPU": "", "Network": ""}), patch(
                "pavis_core.collect",
                side_effect=lambda name, _: {"samples": [[99], [99]]} if name == "CPU"
                else (_ for _ in ()).throw(subprocess.TimeoutExpired("probe", 1)),
            ), patch("pavis_core.nvidia", return_value={"status": "UNAVAILABLE"}):
                first = scan(root)
                second = scan(root, retention=1)
            self.assertEqual(first["results"][1]["status"], "TIMEOUT")
            self.assertEqual(second["verdict"], "WARNING")
            self.assertEqual(second["results"][0]["findings"][0]["prior_scans"], 1)
            self.assertEqual(history(root), [second])

    def test_database_failure_and_cancelled_scan(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pavis.sqlite").write_bytes(b"invalid database")
            cancel = Event()
            cancel.set()
            with patch("pavis_core.nvidia", return_value={"status": "UNAVAILABLE"}):
                report = scan(root, cancelled=cancel)
            self.assertEqual(len(report["results"]), 12)
            self.assertIn("database_error", report["results"][-1]["data"])
            self.assertEqual(report["verdict"], "UNKNOWN")

    def test_duplicate_scan_lock(self):
        with TemporaryDirectory() as directory:
            with scan_lock(Path(directory)), self.assertRaises(ScanBusy):
                scan(Path(directory))

    def test_local_ai_failure_preserves_report(self):
        report = {"verdict": "UNKNOWN", "results": []}
        original = json.dumps(report)
        with patch("pavis_core.discover_model", return_value=None), self.assertRaises(RuntimeError):
            explain(report)
        with patch("pavis_core.local_json", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            explain(report, (11434, "ollama", "qwen2.5:3b"))
        self.assertEqual(json.dumps(report), original)


if __name__ == "__main__":
    unittest.main()
