"""Software-setup template key names. No serial port is opened."""

from __future__ import annotations

import json
import unittest
from io import StringIO
from contextlib import redirect_stdout

from clickplusplus.cli import main
from clickplusplus.coverage import coverage
from clickplusplus.setup import SetupError, setup_keys, setup_sections


class SetupTests(unittest.TestCase):
    def test_named_template_keys(self) -> None:
        sections = setup_sections()
        self.assertEqual(len(sections), 16)
        pid = setup_keys("pidsetup")[0]
        self.assertEqual(pid["name"], "PIDSetup")
        self.assertIn("PIDName", pid["keys"])
        self.assertIn("CStart", pid["keys"])
        self.assertIn("DSStart", pid["keys"])
        self.assertIn("RampSork1", pid["keys"])
        self.assertIn("BatteryInstall", setup_keys("Battery")[0]["keys"])
        self.assertIn("IsEnable_1", setup_keys("PWM")[0]["keys"])
        self.assertNotIn("value", pid)
        with self.assertRaises(SetupError):
            setup_keys("Sec1")

    def test_cli_and_coverage(self) -> None:
        buffer = StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(main(["setup", "Battery", "--json"]), 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["keys"][0], "BatteryInstall")
        areas = {row["id"]: row["status"] for row in coverage()}
        self.assertEqual(areas["system-config"], "catalog")
        self.assertEqual(areas["runtime-data"], "closed")


if __name__ == "__main__":
    unittest.main()
