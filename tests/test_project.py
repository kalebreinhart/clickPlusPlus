"""Address catalog and project nicknames. No serial port is opened."""

from __future__ import annotations

import json
import tempfile
import unittest
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path

from clickplusplus.catalog import CatalogError, describe, ranges, system_names
from clickplusplus.cli import main
from clickplusplus.coverage import coverage
from clickplusplus.ladder import format_ladder
from clickplusplus.mnemonic import encode_file, encode_words
from clickplusplus.programs import bench_rungs
from clickplusplus.project import ProjectError, init_project, project_image, resolved_rungs, set_address


class CatalogTests(unittest.TestCase):
    def test_map_counts_and_known_names(self) -> None:
        self.assertEqual(len(ranges()), 73)
        self.assertEqual(len(system_names()), 341)
        mode = describe("_PLC_Mode")
        self.assertEqual(mode["address"], "SC11")
        self.assertEqual(mode["access"], "R")
        self.assertFalse(mode["ladder"])
        always = describe("SC1")
        self.assertEqual(always["system_nickname"], "_Always_ON")
        self.assertEqual(describe("SC50")["access"], "R")

    def test_bench_addresses_and_basic_inputs(self) -> None:
        y301 = describe("Y301")
        self.assertEqual(y301["listed_in"], "plctype0")
        self.assertTrue(y301["ladder"])
        x133 = describe("X133")
        self.assertEqual(x133["listed_in"], "cpu-ladder")
        self.assertTrue(x133["ladder"])
        x105 = describe("X105")
        self.assertEqual(x105["listed_in"], "plctype0")
        self.assertTrue(x105["ladder"])
        x1 = describe("X1")
        self.assertFalse(x1["ladder"])
        self.assertEqual(describe("DS1")["datatype"], "INT")
        with self.assertRaises(CatalogError):
            describe("not-an-address")


class ProjectTests(unittest.TestCase):
    def test_nickname_resolves_to_the_bench_word(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            init_project(root)
            text = format_ladder(bench_rungs()).replace("LD C321\n", "LD RunPermit\n")
            (root / "main.ladder").write_text(text, encoding="utf-8")
            set_address(root, "C", 321, nickname="RunPermit", comment="permit")
            self.assertEqual(encode_words(resolved_rungs(root)), encode_words(bench_rungs()))
            self.assertEqual(project_image(root)[48:], encode_file(bench_rungs()))

    def test_rejects_bad_nicknames_and_system_rows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            init_project(root)
            set_address(root, "C", 1, nickname="Motor")
            with self.assertRaises(ProjectError):
                set_address(root, "C", 2, nickname="Motor")
            with self.assertRaises(ProjectError):
                set_address(root, "C", 2, nickname="_Hidden")
            with self.assertRaises(ProjectError):
                set_address(root, "C", 2, nickname="AND")
            with self.assertRaises(ProjectError):
                set_address(root, "SC", 11, nickname="Mode", retentive=True)
            (root / "main.ladder").write_text("LD Missing\nOUT C1\n", encoding="utf-8")
            with self.assertRaises(ProjectError):
                resolved_rungs(root)

    def test_cli_project_and_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            buffer = StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(main(["project", "init", str(root), "--json"]), 0)
                self.assertEqual(main([
                    "project", "address", str(root), "C10", "--nickname", "Pump", "--json",
                ]), 0)
                code = main(["project", "write", str(root), "--json"])
            self.assertEqual(code, 2)
            self.assertTrue((root / "project.json").is_file())
            saved = json.loads((root / "project.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["addresses"][0]["nickname"], "Pump")
        areas = {row["id"]: row["status"] for row in coverage()}
        self.assertEqual(areas["usb-program"], "proven")
        self.assertEqual(areas["runtime-data"], "closed")
        self.assertEqual(areas["firmware"], "refused")
        self.assertEqual(areas["ckp"], "refused")


if __name__ == "__main__":
    unittest.main()
