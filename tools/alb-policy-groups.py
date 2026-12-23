#!/usr/bin/env python3
"""Extract exact ALB policy groups from a saved HTML page.

Refetch and check the committed table without modifying it:
  curl -fsSL https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html -o /tmp/alb-policy.html
  python3 tools/alb-policy-groups.py /tmp/alb-policy.html --check
For an intentional refresh, pass --date YYYY-MM-DD in place of --check.
"""
import argparse
import datetime
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import tempfile

URL = "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"
NETWORK_URL = URL.replace("/application/", "/network/")
NETWORK_OUTPUT = Path("src/collectors/aws/nlb-policy-groups.json")
OUTPUT = Path("src/collectors/aws/alb-policy-groups.json")
POLICY = re.compile(r"ELBSecurityPolicy-(?:[A-Za-z0-9-]+-)?\d{4}-\d{2}")
SECTIONS = (
    "tls-key-exchange-groups", "fips-key-exchange-groups", "rfc9151-key-exchange-groups",
    "cnsa2-key-exchange-groups", "fs-key-exchange-groups",
)
HEADERS = [("th", True, "Security policy"), ("th", True, "Key exchange groups")]
NETWORK_SECTIONS = {"tls-protocols", "fips-protocols", "rfc9151-protocols", "fs-protocols"}
NETWORK_HEADERS = [("th", True, name) for name in ("Security policies", "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0")]
GROUP = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")


class Tables(HTMLParser):
    """Collect cell text and list items without loading resources or executing markup."""

    def __init__(self):
        super().__init__()
        self.tables = []
        self.depth = 0
        self.ignored = None
        self.names = set()
        self.row = None
        self.cell = None
        self.item = None
        self.section = None
        self.table_sections = []

    def handle_starttag(self, tag, attrs):
        if self.ignored:
            return
        if tag in ("script", "style"):
            self.ignored = tag
        if tag in ("h2", "h3", "h4"):
            self.section = dict(attrs).get("id")
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.tables.append([])
                self.table_sections.append(self.section)
                self.section = None
        if self.depth != 1:
            return
        if tag == "tr":
            self.row = []
            self.tables[-1].append(self.row)
        elif tag in ("td", "th") and self.row is not None:
            plain = not any(name in ("rowspan", "colspan") for name, _ in attrs)
            self.cell = (tag, plain, [], [])
            self.row.append(self.cell)
        elif tag == "li" and self.cell is not None:
            self.item = []
            self.cell[3].append(self.item)

    def handle_endtag(self, tag):
        if self.ignored:
            if tag == self.ignored:
                self.ignored = None
            return
        if tag == "table":
            self.depth -= 1
        if self.depth <= 1 and tag in ("table", "tr", "td", "th", "li"):
            self.item = None
            if tag != "li":
                self.cell = None
            if tag in ("table", "tr"):
                self.row = None

    def handle_data(self, data):
        if self.ignored:
            return
        self.names.update(POLICY.findall(data))
        if self.cell is not None and self.depth == 1:
            self.cell[2].append(data)
            if self.item is not None:
                self.item.append(data)


def normalized(parts):
    return " ".join("".join(parts).split())


def network_policy_names(parser):
    sections = set()
    names = set()
    for section, rows in zip(parser.table_sections, parser.tables, strict=True):
        if section not in NETWORK_SECTIONS:
            continue
        headers = [(tag, plain, normalized(text)) for tag, plain, text, _ in rows[0]] if rows else []
        if headers != NETWORK_HEADERS or section in sections or len(rows) < 2:
            raise ValueError(f"Invalid network policy protocol table in {section}")
        sections.add(section)
        for row in rows[1:]:
            if len(row) != len(NETWORK_HEADERS) or any(tag != "td" or not plain for tag, plain, _, _ in row):
                raise ValueError(f"Malformed network policy row in {section}")
            name, *protocols = [normalized(cell[2]) for cell in row]
            if (not POLICY.fullmatch(name) or name in names
                    or not all(protocol in ("Yes", "No") for protocol in protocols)):
                raise ValueError(f"Malformed or duplicate network policy in {section}")
            names.add(name)
    if sections != NETWORK_SECTIONS or names != parser.names:
        raise ValueError("Network policy protocol sections or names changed")
    return names


def extract(body, date, network=False):
    expected_sections = () if network else SECTIONS
    parser = Tables()
    parser.feed(body.decode("utf-8"))
    parser.close()
    policies = {}
    sections = set()
    for section, rows in zip(parser.table_sections, parser.tables, strict=True):
        headers = [(tag, plain, normalized(text)) for tag, plain, text, _ in rows[0]] if rows else []
        if section not in expected_sections:
            if headers == HEADERS:
                raise ValueError("Unexpected policy group table section")
            continue
        if headers != HEADERS or section in sections:
            raise ValueError(f"Invalid policy group table header in {section}")
        sections.add(section)
        for row in rows[1:]:
            if len(row) != 2 or any(tag != "td" or not plain for tag, plain, _, _ in row):
                raise ValueError(f"Malformed policy row in {section}")
            name = normalized(row[0][2])
            groups = [normalized(parts) for parts in row[1][3]]
            if (not POLICY.fullmatch(name) or not groups or not all(GROUP.fullmatch(group) for group in groups)
                    or len(set(groups)) != len(groups)
                    or re.sub(r"\s+", "", "".join(row[1][2])) != "".join(groups)
                    or name in policies):
                raise ValueError(f"Malformed or duplicate policy row in {section}")
            policies[name] = groups
    if missing := set(expected_sections) - sections:
        raise ValueError(f"Missing policy group table sections: {', '.join(sorted(missing))}")
    names = network_policy_names(parser) if network else parser.names
    if not (names if network else policies):
        raise ValueError("No explicit policy groups")
    return {
        "version": 1, "sourceUrl": NETWORK_URL if network else URL, "dateRead": date,
        "sha256": hashlib.sha256(body).hexdigest(),
        "unknownPolicies": sorted(names - policies.keys()),
        "policies": dict(sorted(policies.items())),
    }


def check_policy_changes(committed, table, options):
    previous = set(committed["policies"])
    current = set(table["policies"])
    previous_names = previous | set(committed.get("unknownPolicies", []))
    current_names = current | set(table["unknownPolicies"])
    added = (current - previous) | (current_names - previous_names)
    removed = (previous - current) | (previous_names - current_names)
    for flag, actual, accepted in (
        ("--accept-removed", removed, options.accept_removed),
        ("--accept-added", added, options.accept_added),
    ):
        if actual != set(accepted):
            names = ", ".join(sorted(actual)) or "none"
            raise ValueError(f"{flag} must name exactly these policies: {names}")


def write_table(path, table):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as target:
            temporary = Path(target.name)
            target.write(json.dumps(table, indent=2) + "\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("page", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--network", action="store_true")
    parser.add_argument("--accept-added", action="append", default=[])
    parser.add_argument("--accept-removed", action="append", default=[])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--date", type=datetime.date.fromisoformat)
    mode.add_argument("--check", action="store_true")
    options = parser.parse_args()
    options.output = options.output or (NETWORK_OUTPUT if options.network else OUTPUT)
    try:
        if options.check and (options.accept_added or options.accept_removed):
            raise ValueError("Policy change acknowledgements are only for regeneration")
        committed = json.loads(options.output.read_text())
        date = committed["dateRead"] if options.check else options.date.isoformat()
        table = extract(options.page.read_bytes(), date, options.network)
        if options.check:
            if committed != table:
                raise ValueError("Published policy table differs from the committed table. Review the source and regenerate.")
        else:
            check_policy_changes(committed, table, options)
            write_table(options.output, table)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    unknown = table["unknownPolicies"]
    print(f"{len(table['policies'])} policies, {len(unknown)} named policies without explicit groups")
    for policy in unknown:
        print(policy)



if __name__ == "__main__":
    main()
