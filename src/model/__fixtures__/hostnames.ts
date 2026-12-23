// The one hostname fixture table. src/model/hostnames.test.ts runs it against hostnameIssues directly and
// src/model/config.test.ts through the config schema; the renderer and the Connect tool reuse it. One install per
// estate: the console is console.<zone> and the signing page sign.<zone>, so every accepted row is that pair and every
// refused row is some other shape. Every name is fictional.

export interface HostnameCase {
  name: string;
  console: string;
  signer: string;
  zone: string;
  // Empty: accepted. Otherwise each pattern matches at least one of the issues.
  refused: readonly RegExp[];
}

const ZONE_AT_LIMIT = `${"x".repeat(44)}.example.com`;
const ZONE_OVER_LIMIT = `x${ZONE_AT_LIMIT}`;
const LONG_ZONE_OK = `${"x".repeat(63)}.${"y".repeat(51)}.com`; // 119 characters: sign.<zone> is 124
const LONG_ZONE_OVER = `${"x".repeat(63)}.${"y".repeat(52)}.com`; // 120 characters: sign.<zone> is 125

export const HOSTNAME_CASES: readonly HostnameCase[] = [
  {
    name: "the two fixed addresses under a product zone",
    console: "console.wardensec.example.com",
    signer: "sign.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [],
  },
  {
    name: "a multi-label public suffix: example.co.uk is the site, not co.uk",
    console: "console.wardensec.example.co.uk",
    signer: "sign.wardensec.example.co.uk",
    zone: "wardensec.example.co.uk",
    refused: [],
  },
  {
    name: "an exception rule: www.ck is registrable although *.ck is a suffix",
    console: "console.www.ck",
    signer: "sign.www.ck",
    zone: "www.ck",
    refused: [],
  },
  {
    name: "a console address of exactly 64 characters",
    console: `console.${ZONE_AT_LIMIT}`,
    signer: `sign.${ZONE_AT_LIMIT}`,
    zone: ZONE_AT_LIMIT,
    refused: [],
  },
  {
    name: "a console address of 65 characters",
    console: `console.${ZONE_OVER_LIMIT}`,
    signer: `sign.${ZONE_OVER_LIMIT}`,
    zone: ZONE_OVER_LIMIT,
    refused: [/AWS ACM.*console\.<zone>.*64/],
  },
  {
    name: "a signing address of exactly 124 characters still exceeds the console limit",
    console: `console.${LONG_ZONE_OK}`,
    signer: `sign.${LONG_ZONE_OK}`,
    zone: LONG_ZONE_OK,
    refused: [/AWS ACM.*console\.<zone>.*64/],
  },
  {
    name: "an environment label where the console label belongs",
    console: "dev.wardensec.example.com",
    signer: "sign.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [/The console address must be console\.wardensec\.example\.com, not dev\.wardensec\.example\.com/],
  },
  {
    name: "the signing page under an environment label",
    console: "console.wardensec.example.com",
    signer: "sign.dev.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [/The signing address must be sign\.wardensec\.example\.com, not sign\.dev\.wardensec\.example\.com/],
  },
  {
    name: "the signing page under the console, where it used to sit",
    console: "console.wardensec.example.com",
    signer: "sign.console.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [/The signing address must be sign\.wardensec\.example\.com/],
  },
  {
    name: "the console under the signer",
    console: "x.sign.wardensec.example.com",
    signer: "sign.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [/cannot sit under the signing address/],
  },
  {
    name: "the console on the signer's address",
    console: "sign.wardensec.example.com",
    signer: "sign.wardensec.example.com",
    zone: "wardensec.example.com",
    refused: [/need different addresses/],
  },
  {
    name: "console.example.co.uk vs sign.other.co.uk: two sites under the list, one under a last-two-labels rule",
    console: "console.example.co.uk",
    signer: "sign.other.co.uk",
    zone: "example.co.uk",
    refused: [/share one registrable domain.*example\.co\.uk.*other\.co\.uk/],
  },
  {
    name: "a console that is itself a public suffix (*.elb.amazonaws.com)",
    console: "console.elb.amazonaws.com",
    signer: "sign.elb.amazonaws.com",
    zone: "elb.amazonaws.com",
    refused: [/itself a public suffix/],
  },
  {
    name: "a public-suffix zone (co.uk)",
    console: "console.co.uk",
    signer: "sign.co.uk",
    zone: "co.uk",
    refused: [/co\.uk is a public suffix/],
  },
  {
    name: "a public-suffix zone from the private section (github.io)",
    console: "console.github.io",
    signer: "sign.github.io",
    zone: "github.io",
    refused: [/github\.io is a public suffix/],
  },
  {
    name: "a public-suffix zone by a wildcard rule (*.kawasaki.jp)",
    console: "console.shop.kawasaki.jp",
    signer: "sign.shop.kawasaki.jp",
    zone: "shop.kawasaki.jp",
    refused: [/shop\.kawasaki\.jp is a public suffix/],
  },
  {
    name: "a signing address over 124 characters",
    console: `console.${LONG_ZONE_OVER}`,
    signer: `sign.${LONG_ZONE_OVER}`,
    zone: LONG_ZONE_OVER,
    refused: [/is 125 characters; keep sign\.<zone> within 124/],
  },
];
