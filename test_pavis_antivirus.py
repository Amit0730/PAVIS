from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import pavis_antivirus as av


class AntivirusTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.before = dict(enabled=True, end=None)
        self.after = dict(enabled=True, start="2026-12-13T09:00:02+00:00",end="2026-12-13T09:20:00+00:00")

    def report(self):
        return next(av.reports(self.root).glob("*.txt")).read_text(encoding="utf8")

    def simulate(self, responses, source="Manual"):
        with patch.object(av, "ps", side_effect=responses) as ps, patch.object(av.time,"sleep"), patch.object(av,"stamp",return_value="2026-12-13T09:00:00+00:00"):
            result = av.run(self.root, source)
            if ps.call_count > 1:
                self.assertIn("Start-MpScan -ScanType FullScan",ps.call_args_list[1].args[0])
            return result

    def test_no_engine(self):
        self.assertEqual(self.simulate([dict(enabled=False)]),1)
        self.assertIn("unverified",self.report())

    def test_no_rights(self):
        self.assertEqual(self.simulate([PermissionError("blocked")]),1)
        self.assertIn("blocked",self.report())

    def test_stale(self):
        self.assertEqual(self.simulate([self.after,{}]+[self.after]*6),1)
        self.assertNotIn("No new detections",self.report())

    def test_login(self):
        self.assertEqual(self.simulate([self.before,{},self.after,dict(count=0, records=[])],"Sign-in"),0)
        self.assertIn("No new detections reported", self.report())

    def test_detection(self):
        records=[dict(name="Test alert",id="1",resources=["Example"],action_success=False)]
        self.assertEqual(self.simulate([self.before,{},self.after,dict(count=1,records=records)]),0)
        self.assertIn("Test alert",self.report())

    def test_missing_history(self):
        self.assertEqual(self.simulate([self.before,{},self.after,PermissionError("blocked")]),1)
        self.assertIn("Detection history unavailable", self.report())

    def test_duplicate(self):
        folder=av.reports(self.root)
        folder.mkdir()
        with (folder/"scan.lock").open("a+b") as h:
            av.msvcrt.locking(h.fileno(),av.msvcrt.LK_NBLCK,1)
            self.assertTrue(av.active(self.root))
            self.assertEqual(av.run(self.root,"Manual"),3)
        self.assertFalse(av.active(self.root))
