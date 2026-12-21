"""Unit and security tests for PAVIS AI Security Agent and PavisMesh."""
import tempfile
import unittest
from pathlib import Path

from pavis_agent import EICAR_PREFIX, PavisMemoryStore, PavisSecurityAgent
from pavis_mesh import PavisMesh, sign_envelope


class FakeQwen:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def health(self):
        return {"status": "online", "endpoint": "http://127.0.0.1:8080"}

    def chat(self, msg, **kwargs):
        self.calls.append(msg)
        return "Simulated risk note."

    def chat_json(self, msg, **kwargs):
        self.calls.append(msg)
        return self.responses.pop(0)


class PavisAgentTests(unittest.TestCase):
    def test_eicar_detection_and_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eicar = tmp_path / "eicar_test.txt"
            eicar.write_text(EICAR_PREFIX + "\n", encoding="utf-8")

            mem = PavisMemoryStore(tmp_path / "mem.sqlite")
            qwen = FakeQwen([
                {"thought": "Scan target file", "plan": ["scan_file", "complete"], "action": "scan_file", "args": {"path": str(eicar)}},
                {"done": True, "severity": "CRITICAL", "summary": "EICAR test file detected", "findings": ["EICAR"], "recommendations": ["Quarantine"]},
            ])
            agent = PavisSecurityAgent(qwen_client=qwen, memory=mem, quarantine_dir=tmp_path / "quarantine")
            res = agent.run_task(f"Inspect {eicar}")
            self.assertTrue(res["ok"])
            self.assertEqual(res["severity"], "CRITICAL")
            self.assertEqual(len(mem.recall_recent()), 1)

            qres = agent.tool_quarantine_file(str(eicar), "EICAR test")
            self.assertTrue(qres["ok"])
            self.assertTrue(qres["verified_removed"])
            self.assertTrue(qres["verified_quarantined"])

    def test_learning_is_reversible(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = PavisMemoryStore(Path(tmp) / "mem.sqlite")
            lid = mem.add_lesson("test:HIGH", "Always check encoded PS scripts")
            self.assertEqual(len(mem.active_lessons()), 1)
            self.assertTrue(mem.rollback_lesson(lid))
            self.assertEqual(len(mem.active_lessons()), 0)

    def test_mesh_hmac_and_acl_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            mesh = PavisMesh("PAVIS", port=18782, audit_log_path=Path(tmp) / "audit.jsonl", secret=b"test-secret-key")
            mesh.start()
            try:
                # Bad signature rejected
                client = PavisMesh("ARVIS", port=18781, audit_log_path=Path(tmp) / "c.jsonl", secret=b"wrong-secret")
                resp = client.send("PAVIS", "health_status", {}, port_override=18782)
                self.assertFalse(resp["ok"])
                self.assertIn("401", resp["error"])

                # ARVIS cannot send emergency_stop to PAVIS
                valid_arvis = PavisMesh("ARVIS", port=18781, audit_log_path=Path(tmp) / "c2.jsonl", secret=b"test-secret-key")
                resp2 = valid_arvis.send("PAVIS", "emergency_stop", {"reason": "forged"}, port_override=18782)
                self.assertFalse(resp2["ok"])
                self.assertIn("403", resp2["error"])

                # Hop limit > 3 rejected
                resp3 = valid_arvis.send("PAVIS", "health_status", {}, hop_count=4, port_override=18782) if False else None
                with self.assertRaises(ValueError):
                    valid_arvis.send("PAVIS", "health_status", {}, hop_count=4, port_override=18782)
            finally:
                mesh.stop()


if __name__ == "__main__":
    unittest.main()
