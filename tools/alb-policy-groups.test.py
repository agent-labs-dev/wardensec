"""Offline tests for the ALB policy documentation extractor."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

TOOL = "tools/alb-policy-groups.py"
EXTRACT = runpy.run_path(TOOL)["extract"]
FIXTURE = Path("tools/__fixtures__/alb-policy-groups/table.html").read_bytes()
COMMITTED = json.loads(Path("src/collectors/aws/alb-policy-groups.json").read_text())
DATE = COMMITTED["dateRead"]
NAME = "ELBSecurityPolicy-2016-08"
NEW_NAME = "ELBSecurityPolicy-Fixture-2026-12"


class AlbPolicyGroupsTest(unittest.TestCase):
    def test_reduced_table_matches_every_committed_name_and_group_order(self):
        self.assertEqual(EXTRACT(FIXTURE, DATE), {**COMMITTED, "sha256": hashlib.sha256(FIXTURE).hexdigest()})

    def test_changed_page_fails_check_without_rewriting_the_table(self):
        pinned = {**COMMITTED, "sha256": hashlib.sha256(FIXTURE).hexdigest()}
        result, output = self.execute(FIXTURE, "--check", committed=pinned)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, json.dumps(pinned).encode())
        for changed in (FIXTURE + b"\n<!-- changed -->", FIXTURE.replace(b"secp256r1", b"GroupA", 1)):
            with self.subTest(changed=hashlib.sha256(changed).hexdigest()):
                self.refused(changed, "differs from the committed table", "--check", committed=pinned)

    def test_a_renamed_header_in_one_of_multiple_tables_refuses_regeneration(self):
        header = b"<th>Key exchange groups</th>"
        first = FIXTURE.index(header)
        offset = FIXTURE.index(header, first + len(header))
        changed = FIXTURE[:offset] + FIXTURE[offset:].replace(header, b"<th>Groups</th>", 1)
        self.refused(changed, "Invalid policy group table header")

    def test_missing_table_refuses_regeneration(self):
        changed = re.sub(rb"<h3 id=\"fips-key-exchange-groups\".*?</table>", b"", FIXTURE, count=1, flags=re.S)
        self.refused(changed, "Missing policy group table sections: fips-key-exchange-groups")

    def test_malformed_row_refuses_regeneration(self):
        self.refused(FIXTURE.replace(b"</ul></td>", b"</ul>unexpected text</td>", 1), "Malformed or duplicate policy row")

    def test_dropped_row_requires_its_exact_name(self):
        dropped = re.sub(rb"<tr><td><code>" + NAME.encode() + rb"</code>[^\n]*\n", b"", FIXTURE, count=1)
        self.refused(dropped, f"--accept-removed must name exactly these policies: {NAME}")
        result, output = self.execute(dropped, "--date", DATE, "--accept-removed", NAME)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(NAME, json.loads(output)["policies"])

    def test_added_row_requires_its_exact_name(self):
        row = f"<tr><td>{NEW_NAME}</td><td><ul><li>GroupA</li></ul></td></tr>".encode()
        changed = FIXTURE.replace(b"</tbody>", row + b"</tbody>", 1)
        self.refused(changed, f"--accept-added must name exactly these policies: {NEW_NAME}")
        result, output = self.execute(changed, "--date", DATE, "--accept-added", NEW_NAME)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(output)["policies"][NEW_NAME], ["GroupA"])

    def test_network_protocol_tables_track_names_without_claiming_groups(self):
        sections = ("tls", "fips", "rfc9151", "fs")
        headers = "".join(f"<th>{name}</th>" for name in
                          ("Security policies", "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"))
        names = sorted(f"ELBSecurityPolicy-Fixture-{section}-2026-12" for section in sections)
        body = "".join(
            f'<h3 id="{section}-protocols">Protocols</h3><table><tr>{headers}</tr>'
            f"<tr><td>ELBSecurityPolicy-Fixture-{section}-2026-12</td>"
            "<td>Yes</td><td>No</td><td>No</td><td>No</td></tr></table>"
            for section in sections
        ).encode()
        table = EXTRACT(body, DATE, network=True)
        self.assertEqual(table["unknownPolicies"], names)
        self.assertEqual(table["policies"], {})
        self.refused(body.replace(b"TLS 1.3", b"Protocol", 1),
                     "Invalid network policy protocol table", "--network", "--date", DATE, committed=table)
        self.refused(body + f"<p>{NEW_NAME}</p>".encode(),
                     "Network policy protocol sections or names changed", "--network", "--date", DATE, committed=table)

    def refused(self, body, message, *flags, committed=COMMITTED):
        result, output = self.execute(body, *(flags or ("--date", DATE)), committed=committed)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(output, json.dumps(committed).encode())

    @staticmethod
    def execute(body, *flags, committed=COMMITTED):
        with tempfile.TemporaryDirectory() as directory:
            page = Path(directory, "page.html")
            page.write_bytes(body)
            target = Path(directory, "table.json")
            target.write_bytes(json.dumps(committed).encode())
            result = subprocess.run(
                [sys.executable, TOOL, str(page), "--output", str(target), *flags],
                capture_output=True, text=True, check=False,
            )
            return result, target.read_bytes()


if __name__ == "__main__":
    unittest.main()
