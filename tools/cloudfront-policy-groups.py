#!/usr/bin/env python3
"""Generate the TLS 1.3 group table from the provider's viewer policy documentation."""
import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

URL = (
    "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "secure-connections-supported-viewer-protocols-ciphers.html"
)
OUTPUT = Path(__file__).resolve().parents[1] / "src/pq/data/cloudfront-policy-groups.json"
POLICIES = (
    "SSLv3 TLSv1 TLSv1_2016 TLSv1.1_2016 TLSv1.2_2018 TLSv1.2_2019 "
    "TLSv1.2_2021 TLSv1.2_2025 TLSv1.3_2025"
).split()
PROTOCOLS = "TLSv1.3 TLSv1.2 TLSv1.1 TLSv1 SSLv3".split()
CLASSICAL = ["prime256v1", "X25519", "secp384r1"]
HYBRID = ["X25519MLKEM768", "SecP256r1MLKEM768"]


def one(pattern, page):
    matches = re.findall(pattern, page, re.S)
    if len(matches) != 1:
        raise ValueError("Expected a unique CloudFront policy documentation section")
    return matches[0]


def parse(page):
    table = one(r"<table\b[^>]*>\s*<thead>(?:(?!</table>).)*?>Security policy</th>((?:(?!</table>).)*)</table>", page)
    columns = re.findall(r"<th>([^<]*)</th>", one(r"(.*?)</thead>", table))
    if columns != ["", *POLICIES]:
        raise ValueError("Viewer policy columns changed")
    matrix = one(r"Supported SSL/TLS protocols</b>(.*?)Supported TLSv1\.3 ciphers</b>", table)
    rows = []
    for row in re.findall(r"<tr>(.*?)</tr>", matrix, re.S):
        cells = re.findall(r"<td tabindex=\"-1\">([^<]*)</td>", row)
        if len(cells) != len(POLICIES) + 1 or any(value not in {"", "♦"} for value in cells[1:]):
            raise ValueError("Viewer protocol matrix layout changed")
        rows.append(cells)
    if [row[0] for row in rows] != PROTOCOLS:
        raise ValueError("Viewer protocol names changed")

    group_section = one(
        r'<h2 id="secure-connections-openssl-rfc-cipher-names">[^<]+</h2>'
        r"((?:(?!<table\b).)*)<table\b",
        page,
    )
    lists = re.split(r'<ul class="itemizedlist">', group_section)
    if len(lists) != 4:
        raise ValueError("Viewer group lists changed")
    code = r'<p><code class="code">([^<]+)</code></p>'
    classical = re.findall(code, lists[1])
    hybrid = re.findall(code, lists[2])
    note = one(r'<div class="awsdocs-note-text"><p>([^<]+)</p></div>', group_section)
    constraint_digest = hashlib.sha256(" ".join(note.split()).encode("utf-8")).hexdigest()
    if (
        classical != CLASSICAL
        or hybrid != HYBRID
        or len(re.findall(r"<code\b", group_section)) != len(CLASSICAL) + len(HYBRID)
        or constraint_digest != "c0912abed59078b300faca495211384e7127c611c8da6fc9063aa80fdf1f8ac8"
    ):
        raise ValueError("Viewer groups or TLS 1.3 constraint changed")
    return {
        "policies": {
            policy: [row[0] for row in rows if row[column] == "♦"]
            for column, policy in enumerate(columns[1:], 1)
        },
        "serviceTls13Groups": [*classical, *hybrid],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("page", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    raw = args.page.read_bytes()
    facts = parse(raw.decode("utf-8"))
    if args.check:
        current = json.loads(OUTPUT.read_text())
        if current.get("version") != 2 or current.get("sourceUrl") != URL or any(
            current.get(key) != value for key, value in facts.items()
        ):
            raise SystemExit("The published CloudFront viewer policy table changed")
        return
    data = {
        "version": 2,
        "sourceUrl": URL,
        "dateRead": datetime.now(timezone.utc).date().isoformat(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        **facts,
    }
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
