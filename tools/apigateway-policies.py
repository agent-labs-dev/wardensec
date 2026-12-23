#!/usr/bin/env python3
"""Generate the API Gateway security policy table from the provider's published policy pages."""
import argparse
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path

URL = "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html"
FIXED_URL = "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html"
OUTPUT = Path(__file__).resolve().parents[1] / "src/collectors/aws/apigateway-policies.json"
REGIONAL = (
    "SecurityPolicy_TLS13_1_3_2025_09 SecurityPolicy_TLS13_1_3_FIPS_2025_09 "
    "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09 SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 "
    "SecurityPolicy_TLS13_1_2_PQ_2025_09 SecurityPolicy_TLS13_1_2_2021_06 TLS_1_2 TLS_1_0"
).split()
EDGE = (
    "SecurityPolicy_TLS13_2025_EDGE SecurityPolicy_TLS12_PFS_2025_EDGE SecurityPolicy_TLS12_2018_EDGE "
    "TLS_1_2 TLS_1_0"
).split()
DOMAINS_ONLY = " (edge-optimized custom domain names only)"
PROTOCOLS = {"TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0"}
CIPHER_GROUPS = {"TLS1.3", "TLS1.2", "TLS1.0-TLS1.2"}
HYBRID_DIGEST = "6cf2ce16407d4f8be2e54cc8d82e9253cf2a137fc9510a362309addfeac888f1"
FIXED_DIGEST = "a6fd77c85767e21883176e9c41093c019f0e1167dfc0ac44c14cf72731902ce4"
FIXED_POLICY = "TLS_1_2"


def one(pattern, page, what, flags=0):
    matches = re.findall(pattern, page, re.S | flags)
    if len(matches) != 1:
        raise ValueError(f"Expected one {what}")
    return matches[0]


def plain(fragment):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def digest(fragment):
    return hashlib.sha256(plain(fragment).encode("utf-8")).hexdigest()


def table(page, section, names):
    body = one(rf'<h2 id="{section}">[^<]+</h2>((?:(?!<h2\b).)*)', page, f"{section} section", re.I)
    scoped = one(r"<table\b[^>]*>(.*?)</table>", body, f"{section} table", re.I)
    # Tag names match in any case, as HTML reads them. Every row counts, with or without attributes; a row, header or
    # cell in any other shape fails closed.
    tag = re.S | re.I
    rows = re.findall(r"<tr\b([^>]*)>(.*?)</tr>", scoped, tag)
    if not rows or len(rows) != len(re.findall(r"<tr\b", scoped, tag)) or any(attrs.strip() for attrs, _ in rows):
        raise ValueError(f"{section} row layout changed")
    rows = [content for _, content in rows]
    if re.findall(r"<th\b([^>]*)>", rows[0], tag) != [""] * 3 or any(
        re.search(r"<th\b", row, tag) for row in rows[1:]
    ):
        raise ValueError(f"{section} columns changed")
    header = [plain(cell) for cell in re.findall(r"<th>(.*?)</th>", rows[0], tag)]
    if header[1:] != ["Supported TLS versions", "Supported ciphers"] or header[0] not in {
        "Security policy",
        "Security policy name",
    }:
        raise ValueError(f"{section} columns changed")
    policies = {}
    for row in rows[1:]:
        cells = re.findall(r'<td tabindex="-1">(.*?)</td>', row, tag)
        if len(cells) != 3 or len(re.findall(r"<td\b", row, tag)) != 3:
            raise ValueError(f"{section} row layout changed")
        label = plain(cells[0])
        name = label.removesuffix(DOMAINS_ONLY)
        protocols = re.findall(r"TLS1\.[0-3]", plain(cells[1]))
        if not protocols or plain(cells[1]).replace(" ", "") != "".join(protocols) or set(protocols) - PROTOCOLS:
            raise ValueError(f"{section} protocols changed")
        blocks = re.findall(
            r'<h6 class="awsdocs-block-title">([^<]+)</h6>\s*<ul class="itemizedlist">(.*?)</ul>', cells[2], tag
        )
        ciphers = {}
        for title, items in blocks:
            group = title.strip()
            names_in_group = [plain(item) for item in re.findall(r"<p>(.*?)</p>", items, tag)]
            if group not in CIPHER_GROUPS or group in ciphers or not names_in_group:
                raise ValueError(f"{section} cipher groups changed")
            ciphers[group] = names_in_group
        if not ciphers or len(re.findall(r"<h6\b", cells[2], tag)) != len(blocks) or name in policies:
            raise ValueError(f"{section} cipher layout changed")
        policies[name] = {"protocols": protocols, "ciphers": ciphers}
        if label != name:
            policies[name]["customDomainsOnly"] = True
    if list(policies) != names:
        raise ValueError(f"{section} policy names changed")
    return policies


def tables(page):
    regional = table(page, "apigateway-security-policies-non-edge", REGIONAL)
    edge = table(page, "apigateway-security-policies-edge-optimized", EDGE)
    if any(row.get("customDomainsOnly") for row in regional.values()) or [
        name for name, row in edge.items() if row.get("customDomainsOnly")
    ] != ["TLS_1_2"]:
        raise ValueError("Custom-domain-only qualifiers changed")
    return regional, edge


def hybrid_statement(page):
    hybrid = one(r'<p>Policies that contain <code class="code">PQ</code>(.*?)</p>', page, "hybrid statement")
    if digest(hybrid) != HYBRID_DIGEST:
        raise ValueError("Hybrid key exchange statement changed")


def fixed_policy(fixed_page):
    pattern = r"<p>([^<]*you can only choose a security policy for REST(?:(?!</p>).)*)</p>"
    fixed = one(pattern, fixed_page, "fixed policy")
    if digest(fixed) != FIXED_DIGEST or f'<code class="code">{FIXED_POLICY}</code>' not in fixed:
        raise ValueError("HTTP and WebSocket policy statement changed")


def parse(page, fixed_page):
    regional, edge = tables(page)
    hybrid_statement(page)
    fixed_policy(fixed_page)
    names = [*regional, *(name for name in edge if name not in regional)]
    return {
        "regional": regional,
        "edge": edge,
        "hybridKeyExchange": [name for name in names if "_PQ_" in name],
        "httpAndWebSocketPolicy": FIXED_POLICY,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("page", type=Path)
    parser.add_argument("fixed_page", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    raw = args.page.read_bytes()
    fixed_raw = args.fixed_page.read_bytes()
    facts = parse(raw.decode("utf-8"), fixed_raw.decode("utf-8"))
    if args.check:
        current = json.loads(OUTPUT.read_text())
        if (
            current.get("version") != 1
            or current.get("sourceUrl") != URL
            or current.get("fixedPolicySource", {}).get("url") != FIXED_URL
            or any(current.get(key) != value for key, value in facts.items())
        ):
            raise SystemExit("The published API Gateway security policy table changed")
        return
    today = datetime.now(timezone.utc).date().isoformat()
    data = {
        "version": 1,
        "sourceUrl": URL,
        "dateRead": today,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "fixedPolicySource": {"url": FIXED_URL, "dateRead": today, "sha256": hashlib.sha256(fixed_raw).hexdigest()},
        **facts,
    }
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
