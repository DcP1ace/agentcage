import json
import shutil
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

from agentcage.dashboard import Desk, make_server
from agentcage.workspace import stage_workspace, compute_workspace_diff, load_history
from agentcage.cli import build_parser, main


class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.original = self.root / "example.py"
        self.original.write_text("original\n")
        shadow, report, baseline = stage_workspace(self.root)
        self.addCleanup(shutil.rmtree, shadow, True)
        (shadow / "example.py").write_text("modified\n")
        (shadow / "new.py").write_text("sample-hidden-value\n")
        diff = compute_workspace_diff(self.root, shadow, report, baseline)
        self.desk = Desk(self.root, shadow, diff, "test", ["sample-hidden-value"])
        self.key = next(f["key"] for f in self.desk.state()["files"] if f["name"]=="example.py")

    def approve(self):
        return self.desk.request({"action":"approve","keys":[self.key]})["history"][0]["id"]

    def test_select_and_restore(self):
        self.assertNotIn("sample-hidden-value", json.dumps(self.desk.state()))
        sid = self.approve()
        self.assertEqual(self.original.read_text(), "modified\n")
        self.assertFalse((self.root / "new.py").exists())
        desk = Desk(self.root)
        detail = desk.request({"action":"snapshot","id":sid})
        self.assertIn("+modified", detail["files"][0]["lines"])
        desk.request({"action":"restore","id":sid})
        self.assertEqual(self.original.read_text(), "original\n")
        self.assertEqual(desk.state()["history"][0]["status"], "undone")
        with self.assertRaises(ValueError):
            desk.request({"action":"restore","id":sid})

    def test_later_edit_preserved(self):
        sid = self.approve()
        self.original.write_text("newer")
        with self.assertRaises(ValueError):
            self.desk.request({"action":"restore","id":sid})
        self.assertEqual(self.original.read_text(), "newer")

    def test_decline_and_invalid_selection(self):
        for keys in ([], [-1], [False], [1,1], ["x"], [999]):
            with self.assertRaises(ValueError):
                self.desk.request({"action":"approve","keys":keys})
        self.desk.request({"action":"reject"})
        with self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(self.original.read_text(), "original\n")
        self.assertFalse(load_history(self.root))

    def test_cli(self):
        self.assertTrue(build_parser().parse_args(["run","--review-ui","--","test"]).review_ui)
        self.assertEqual(main(["run","--yes","--review-ui","--","test"]),1)

    def test_loopback(self):
        with make_server(self.desk) as server:
            thread = threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                conn = HTTPConnection(*server.server_address, timeout=3)
                for p in ["/","/desk.js","/desk.css"]:
                    conn.request("GET",p)
                    res=conn.getresponse()
                    self.assertEqual(res.status,200)
                    self.assertNotIn(self.desk.token.encode(),res.read())
                headers={"Origin":f"http://127.0.0.1:{server.server_port}","Content-Type":"application/json"}
                for authorized in (False,True):
                    if authorized:
                        headers["X-Desk"]=self.desk.token
                    conn.request("POST","/desk",json.dumps({"action":"state"}),headers)
                    res=conn.getresponse()
                    self.assertEqual(res.status,200 if authorized else 403)
                    self.assertNotIn(b"sample-hidden-value",res.read())
                conn.close()
            finally:
                server.shutdown()
                thread.join()
