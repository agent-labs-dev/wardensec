"""Regression checks for the CloudFront policy documentation parser."""
import runpy
import unittest
from pathlib import Path

parser = runpy.run_path(str(Path(__file__).with_name("cloudfront-policy-groups.py")))


def fixture(note):
    headers = "".join(f"<th>{name}</th>" for name in parser["POLICIES"])
    rows = "".join(
        f'<tr><td tabindex="-1">{name}</td>'
        + '<td tabindex="-1">♦</td>' * len(parser["POLICIES"])
        + "</tr>"
        for name in parser["PROTOCOLS"]
    )
    table = (
        '<table><thead><tr><th colspan="9">Security policy</th></tr>'
        f"<tr><th></th>{headers}</tr></thead>"
        f"<tr><td><b>Supported SSL/TLS protocols</b></td></tr>{rows}"
        "<tr><td><b>Supported TLSv1.3 ciphers</b></td></tr></table>"
    )
    classical = "".join(f'<p><code class="code">{name}</code></p>' for name in parser["CLASSICAL"])
    hybrid = "".join(f'<p><code class="code">{name}</code></p>' for name in parser["HYBRID"])
    return (
        table + '<h2 id="secure-connections-openssl-rfc-cipher-names">Group fixtures</h2>'
        f'<ul class="itemizedlist">{classical}</ul>'
        f'<ul class="itemizedlist">{hybrid}<div class="awsdocs-note-text"><p>{note}</p></div></ul>'
        '<ul class="itemizedlist"></ul><table></table>'
    )


class PolicyConstraintTest(unittest.TestCase):
    def test_reversed_and_changed_constraints_fail_closed(self):
        for note in (
            "Key exchanges are not supported only with TLS 1.3. TLS 1.2 can support them too.",
            "Key exchanges are only supported with TLS 1.3. TLS 1.2 support is planned.",
        ):
            with self.subTest(note=note), self.assertRaisesRegex(ValueError, "TLS 1.3 constraint"):
                parser["parse"](fixture(note))


if __name__ == "__main__":
    unittest.main()
