"""C2 module catalog and project slot records. No serial port is opened."""

from __future__ import annotations

import json
import tempfile
import unittest
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path

from clickplusplus.cli import main
from clickplusplus.coverage import coverage
from clickplusplus.modules import ModuleError, find_module, list_modules
from clickplusplus.project import ProjectError, init_project, load_project, set_cpu, set_slot


class ModuleCatalogTests(unittest.TestCase):
    def test_counts_and_cpu_flags(self) -> None:
        rows = list_modules()
        self.assertEqual(len(rows), 26)
        self.assertEqual(len(list_modules("cpu")), 6)
        self.assertEqual(len(list_modules("option")), 20)
        basic = find_module("c2-01cpu")
        self.assertEqual(basic["name"], "C2-01CPU")
        self.assertEqual(basic["option_slots"], 0)
        self.assertEqual(basic["current_ma"], 110)
        self.assertTrue(basic["features"]["rs232"])
        self.assertFalse(basic["features"]["wifi"])
        self.assertFalse(basic["features"]["high_speed_counter"])
        full = find_module("C2-03CPU-2")
        self.assertEqual(full["option_slots"], 2)
        self.assertEqual(full["current_ma"], 140)
        self.assertTrue(full["features"]["rs485"])
        self.assertTrue(full["features"]["sd_card"])
        self.assertIn("(2) option slots", full["description"])

    def test_option_fields_keep_the_file_text(self) -> None:
        discrete = find_module("C2-14D1")
        self.assertEqual(discrete["input_points"], 8)
        self.assertEqual(discrete["output_points"], 6)
        self.assertEqual(discrete["current_ma"], 50)
        self.assertEqual(discrete["output_type"], "DC(Sink)")
        analog = find_module("C2-08D1-6C")
        self.assertEqual(
            [(row["side"], row["channel"], row["range"]) for row in analog["channels"]],
            [
                ("AD", 1, "Current (0-20mA)"),
                ("AD", 2, "Current (0-20mA)"),
                ("AD", 3, "Current (0-20mA)"),
                ("AD", 4, "Current (0-20mA)"),
                ("DA", 1, "Current (4-20mA)"),
                ("DA", 2, "Current (4-20mA)"),
            ],
        )
        ac = find_module("C2-14AR")
        self.assertIn("100-120 VAC", ac["description"])
        self.assertEqual(ac["input_voltage"], "24VDC")
        self.assertEqual(find_module("C2-DCM")["current_ma"], 60)
        self.assertEqual(find_module("C2-DCM")["module_type"], "")

    def test_unknown_and_kind_mismatch(self) -> None:
        with self.assertRaises(ModuleError):
            find_module("C0-08ND3")
        with self.assertRaises(ProjectError):
            with tempfile.TemporaryDirectory() as directory:
                init_project(Path(directory) / "job", cpu="C2-14D1")


class ProjectHardwareTests(unittest.TestCase):
    def test_slots_follow_the_cpu(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            init_project(root)
            with self.assertRaises(ProjectError):
                set_slot(root, 1, "C2-14D1")
            set_cpu(root, "C2-01CPU-2")
            set_slot(root, 1, "c2-14d1")
            set_slot(root, 2, "C2-DCM")
            with self.assertRaises(ProjectError):
                set_slot(root, 3, "C2-14D2")
            with self.assertRaises(ProjectError):
                set_slot(root, 1, "C2-02CPU")
            with self.assertRaises(ProjectError):
                set_cpu(root, "C2-01CPU")
            saved = load_project(root)
            self.assertEqual(saved["cpu"], "C2-01CPU-2")
            self.assertEqual(saved["slots"], [
                {"slot": 1, "module": "C2-14D1"},
                {"slot": 2, "module": "C2-DCM"},
            ])

    def test_cli_module_and_slot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            buffer = StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(main(["modules", "--kind", "cpu", "--json"]), 0)
                self.assertEqual(main(["project", "init", str(root), "--cpu", "C2-03CPU", "--json"]), 0)
                code = main(["project", "slot", str(root), "1", "C2-14D1", "--json"])
            self.assertEqual(code, 1)
            listed = json.loads(buffer.getvalue().splitlines()[0])
            self.assertEqual(listed["count"], 6)
            document = load_project(root)
            self.assertEqual(document["cpu"], "C2-03CPU")
            self.assertEqual(document["slots"], [])
        areas = {row["id"]: row["status"] for row in coverage()}
        self.assertEqual(areas["modules"], "catalog")
        self.assertEqual(areas["io-modules"], "partial")


if __name__ == "__main__":
    unittest.main()
