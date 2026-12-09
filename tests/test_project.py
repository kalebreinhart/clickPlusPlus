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
from clickplusplus.ladder import format_ladder, parse_ladder
from clickplusplus.mnemonic import decode_words, encode_file, encode_words
from clickplusplus.programs import bench_rungs
from clickplusplus.project import (
    ProjectError,
    import_addresses,
    init_project,
    load_project,
    project_image,
    resolved_rungs,
    set_address,
)


class CatalogTests(unittest.TestCase):
    def test_map_counts_and_known_names(self) -> None:
        self.assertEqual(len(ranges()), 73)
        self.assertEqual(len(system_names()), 341)
        mode = describe("_PLC_Mode")
        self.assertEqual(mode["address"], "SC11")
        self.assertEqual(mode["access"], "R")
        self.assertTrue(mode["ladder"])
        self.assertEqual(mode["ladder_word"], "0xF00A")
        always = describe("SC1")
        self.assertEqual(always["system_nickname"], "_Always_ON")
        self.assertEqual(describe("SC50")["access"], "R")

    def test_bench_addresses_and_basic_inputs(self) -> None:
        y301 = describe("Y301")
        self.assertEqual(y301["listed_in"], "plctype0")
        self.assertTrue(y301["ladder"])
        x201 = describe("X201")
        self.assertEqual(x201["listed_in"], "plctype0")
        self.assertTrue(x201["ladder"])
        self.assertEqual(x201["ladder_word"], "0xC040")
        x105 = describe("X105")
        self.assertEqual(x105["listed_in"], "plctype0")
        self.assertTrue(x105["ladder"])
        x1 = describe("X1")
        self.assertTrue(x1["ladder"])
        self.assertEqual(x1["ladder_word"], "0xC000")
        ds1 = describe("DS1")
        self.assertEqual(ds1["datatype"], "INT")
        self.assertTrue(ds1["ladder"])
        self.assertEqual(ds1["ladder_word"], "0x0000")
        self.assertEqual(describe("DD1")["ladder_word"], "0x1194")
        self.assertEqual(describe("DH1")["ladder_word"], "0x1964")
        self.assertEqual(describe("DF1")["ladder_word"], "0x1B58")
        self.assertEqual(describe("XD0")["ladder_word"], "0x7C00")
        self.assertEqual(describe("YD0")["ladder_word"], "0x7C40")
        with self.assertRaises(CatalogError):
            describe("not-an-address")

    def test_data_address_words_round_trip(self) -> None:
        self.assertEqual(describe("SD1")["ladder_word"], "0x5000")
        self.assertEqual(describe("TD500")["ladder_word"], "0x61F3")
        self.assertEqual(describe("CTD2")["ladder_word"], "0x6802")
        self.assertEqual(describe("TXT1")["ladder_word"], "0x7000")
        rungs = parse_ladder("LD SC11\nOUT DS2\n\nCOPY SD1 TD1\n")
        decoded = [item for rung in decode_words(encode_words(rungs)) for item in rung]
        self.assertEqual(decoded, [("LD", "SC11"), ("OUT", "DS2"), ("COPY", "SD1 TD1")])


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
        self.assertEqual(areas["ethernet-program"], "proven")
        self.assertEqual(areas["runtime-data"], "proven")
        self.assertEqual(areas["firmware"], "refused")
        self.assertEqual(areas["ckp"], "refused")


class AddressImportTests(unittest.TestCase):
    def test_use_one_rows_are_copied_and_system_rows_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            csv_path = Path(directory) / "Address.csv"
            csv_path.write_text(
                "\ufeff"
                '"AddrKey","MemoryType","Address","DataType","Nickname","Use","InitialValue","Retentive","Comment"\n'
                '83886282,"SC","202",0,"_Fixed_Scan_Mode",0,"0",0,\n'
                '33554733,"C","301",0,"RunPermit",1,,0,"pump"\n'
                '16777517,"Y","301",0,,1,"1",1,\n',
                encoding="utf-8",
            )
            init_project(root)
            result = import_addresses(root, csv_path)
            self.assertEqual(result, {"imported": 2, "skipped_system": 1})
            saved = load_project(root)
            self.assertEqual(saved["addresses"], [
                {
                    "memory": "C",
                    "number": 301,
                    "nickname": "RunPermit",
                    "comment": "pump",
                    "initial": "",
                    "retentive": False,
                },
                {
                    "memory": "Y",
                    "number": 301,
                    "nickname": "",
                    "comment": "",
                    "initial": "1",
                    "retentive": True,
                },
            ])
            bad = Path(directory) / "bad.csv"
            bad.write_text(
                '"AddrKey","MemoryType","Address","DataType","Nickname","Use","InitialValue","Retentive","Comment"\n'
                '1,"C","2",0,"AND",1,,0,\n',
                encoding="utf-8",
            )
            with self.assertRaises(ProjectError):
                import_addresses(root, bad)

    def test_check_reports_ladder_addresses_without_a_row(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "job"
            init_project(root)
            (root / "main.ladder").write_text("LD C1\nOUT C2\n", encoding="utf-8")
            set_address(root, "C", 1, nickname="Start")
            buffer = StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(main(["project", "check", str(root), "--json"]), 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload["missing_addresses"], ["C2"])
            self.assertGreater(payload["bytes"], 0)


if __name__ == "__main__":
    unittest.main()
