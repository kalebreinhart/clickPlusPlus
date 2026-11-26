"""CLICK editor instruction menu. No serial port is opened."""

from __future__ import annotations

import json
import unittest
from io import StringIO
from contextlib import redirect_stdout

from clickplusplus.cli import main
from clickplusplus.menu import MenuError, families


class MenuTests(unittest.TestCase):
    def test_menu_counts_and_file_ids(self) -> None:
        rows = families()
        self.assertEqual(len(rows), 24)
        self.assertEqual(len(families("contact")), 4)
        self.assertEqual(len(families("coil")), 7)
        self.assertEqual(len(families("box")), 13)
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(by_name["Contact(NO)"]["id"], 10001)
        self.assertEqual(by_name["For"]["id"], 10021)
        self.assertEqual(by_name["Next"]["id"], 0)
        self.assertEqual(by_name["End"]["id"], 0)
        self.assertEqual(
            by_name["SD"]["description"],
            'The "Send data" instruction shall configure the PLC to read data from a connected device. '
            "Serial RS 232/RS485 and ASCII communication are supported in this instruction.",
        )
        with self.assertRaises(MenuError):
            families("timer")

    def test_cli_families(self) -> None:
        buffer = StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(main(["families", "--group", "box", "--json"]), 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["count"], 13)
        self.assertEqual(payload["families"][0]["name"], "Timer")


if __name__ == "__main__":
    unittest.main()
