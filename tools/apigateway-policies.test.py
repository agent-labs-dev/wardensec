"""Regression checks for the API Gateway policy documentation parser: every layout change fails closed."""
import runpy
import unittest
from pathlib import Path

parser = runpy.run_path(str(Path(__file__).with_name("apigateway-policies.py")))


def row(label, protocols=("TLS1.3", "TLS1.2"), groups=(("TLS1.3", ["TLS_AES_128_GCM_SHA256"]),)):
    blocks = "".join(
        f'<div class="itemizedlist"><h6 class="awsdocs-block-title">{title}</h6>'
        f'<ul class="itemizedlist">{"".join(f"<li><p>{name}</p></li>" for name in names)}</ul></div>'
        for title, names in groups
    )
    versions = "".join(f"<p>{name}</p>" for name in protocols)
    return f'<tr><td tabindex="-1">{label}</td><td tabindex="-1">{versions}</td><td tabindex="-1">{blocks}</td></tr>'


def section(anchor, rows, first="Security policy"):
    head = "".join(f"<th><p><b>{name}</b></p></th>" for name in (first, "Supported TLS versions", "Supported ciphers"))
    return f'<h2 id="{anchor}">Fixture</h2><table><thead><tr>{head}</tr></thead>{"".join(rows)}</table>'


def page(regional=None, edge=None, hybrid="changed"):
    regional = regional if regional is not None else [row(name) for name in parser["REGIONAL"]]
    edge = edge if edge is not None else [
        row(name + (parser["DOMAINS_ONLY"] if name == "TLS_1_2" else "")) for name in parser["EDGE"]
    ]
    return (
        f'<p>Policies that contain <code class="code">PQ</code> {hybrid}</p>'
        + section("apigateway-security-policies-non-edge", regional)
        + section("apigateway-security-policies-edge-optimized", edge, "Security policy name")
        + '<h2 id="end">End</h2>'
    )


FIXED = "<p>Fixture: you can only choose a security policy for REST <code class=\"code\">TLS_1_2</code></p>"


class LayoutTest(unittest.TestCase):
    def fails(self, message, document, step="tables"):
        with self.assertRaisesRegex(ValueError, message):
            parser[step](document)

    def test_a_renamed_added_or_removed_policy_fails_closed(self):
        names = parser["REGIONAL"]
        self.fails("policy names changed", page(regional=[row(name) for name in names[:-1]]))
        self.fails("policy names changed", page(regional=[row(name) for name in [*names, "TLS_1_3"]]))
        self.fails("policy names changed", page(regional=[row(name.lower()) for name in names]))

    def test_an_added_row_with_attributes_or_an_odd_cell_fails_closed(self):
        names = parser["REGIONAL"]
        rows = [row(name) for name in names]
        added = row("SecurityPolicy_TLS13_1_3_PQ_2027_01").replace("<tr>", '<tr class="highlight">')
        self.fails("row layout changed", page(regional=[*rows, added]))
        odd = row(names[0]).replace('<td tabindex="-1">', '<td class="x">', 1)
        self.fails("row layout changed", page(regional=[odd, *rows[1:]]))
        self.fails("row layout changed", page(regional=[*rows, "<tr><td>stray"]))

    def test_uppercase_tags_are_counted_and_read_like_lowercase_ones(self):
        names = parser["REGIONAL"]
        upper = lambda text: text.replace("<tr>", "<TR>").replace("</tr>", "</TR>").replace("<td ", "<TD ").replace("</td>", "</TD>")
        rows = [row(name) for name in names]
        self.assertEqual(parser["tables"](page(regional=[upper(r) for r in rows])), parser["tables"](page()))
        added = upper(row("SecurityPolicy_TLS13_1_3_PQ_2027_01"))
        self.fails("policy names changed", page(regional=[*rows, added]))
        self.fails("row layout changed", page(regional=[*rows, '<TR CLASS="new-policy"><TD tabindex="-1">x</TD></TR>']))

    def test_changed_protocols_or_cipher_groups_fail_closed(self):
        names = parser["REGIONAL"]
        self.fails("protocols changed", page(regional=[row(names[0], ("TLS1.4",)), *map(row, names[1:])]))
        self.fails("cipher groups changed", page(regional=[row(names[0], groups=(("SSL3", ["X"]),)), *map(row, names[1:])]))
        self.fails("cipher layout changed", page(regional=[row(names[0], groups=()), *map(row, names[1:])]))

    def test_a_moved_custom_domain_qualifier_fails_closed(self):
        self.fails("qualifiers changed", page(edge=[row(name) for name in parser["EDGE"]]))

    def test_changed_hybrid_or_fixed_policy_statements_fail_closed(self):
        self.assertEqual(len(parser["tables"](page())), 2)
        self.fails("Hybrid key exchange statement changed", page(), "hybrid_statement")
        self.fails("Expected one hybrid statement", page().replace('<code class="code">PQ</code>', "PQ"), "hybrid_statement")
        self.fails("HTTP and WebSocket policy statement changed", FIXED, "fixed_policy")
        self.fails("Expected one fixed policy", "<p>No statement</p>", "fixed_policy")
        with self.assertRaisesRegex(ValueError, "Hybrid key exchange statement changed"):
            parser["parse"](page(), FIXED)


if __name__ == "__main__":
    unittest.main()
