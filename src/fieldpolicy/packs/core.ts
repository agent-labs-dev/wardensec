import type { Detector, DetectorKind, ScanContext } from "../detectors.js";

// The `core` detector pack: the sweep patterns that identify credentials, connection strings and PII in a
// content-bearing value.

const B64_40 = /^[A-Za-z0-9/+=]{40}$/;

// Shannon entropy in bits per character.
export function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function firstMatch(re: RegExp, value: string, group = 0): string | undefined {
  const m = re.exec(value);
  return m?.[group];
}

// `kind` is positional and required: whether a match is reportable or merely classifies the value is the one property
// every suppression downstream reads, and it is not a thing to leave to a default.
function regexDetector(
  id: Detector["id"],
  kind: DetectorKind,
  re: RegExp,
  hashScope: Detector["hashScope"],
  gate?: (value: string) => boolean,
): Detector {
  return {
    id,
    pack: "core",
    kind,
    hashScope,
    match: (value) => (gate === undefined || gate(value) ? firstMatch(re, value) : undefined),
  };
}

const includesAny =
  (...needles: string[]) =>
  (value: string): boolean =>
    needles.some((n) => value.includes(n));

export const awsAccessKeyId = regexDetector(
  "aws_access_key_id",
  "credential",
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/,
  "match",
  includesAny("AKIA", "ASIA"),
);

// 40 base64 characters near "secret": in the value itself, or the whole value under a secret-named field.
export const awsSecretKey: Detector = {
  id: "aws_secret_key",
  pack: "core",
  kind: "credential",
  hashScope: "match",
  match(value: string, ctx: ScanContext): string | undefined {
    const trimmed = value.trim();
    if (B64_40.test(trimmed) && ctx.hint !== undefined && /secret/i.test(ctx.hint)) return trimmed;
    if (!/secret/i.test(value)) return undefined;
    return firstMatch(/secret[^\n]{0,24}?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/i, value, 1);
  },
};

export const jwt = regexDetector(
  "jwt",
  "credential",
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  "match",
  includesAny("eyJ"),
);

// Private keys and every other PEM block except a certificate, a public key or a signature: an SSH or PGP signature
// block is published beside what it signs and proves nothing to whoever holds it. A key block anywhere else in the
// same value still matches.
export const pem = regexDetector(
  "pem",
  "credential",
  /-----BEGIN (?![A-Z0-9 ]*(?:CERTIFICATE|CERTIFICATE REQUEST|PUBLIC KEY|PUBLIC KEY BLOCK|X509 CRL|SIGNATURE|SIGNED MESSAGE)-----)[A-Z0-9 ]+-----/,
  "value",
  includesAny("-----BEGIN"),
);

export const slackToken = regexDetector(
  "slack_token",
  "credential",
  /(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{8,}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/,
  "match",
  includesAny("xox", "hooks.slack.com"),
);

export const githubToken = regexDetector(
  "github_token",
  "credential",
  /(?<![A-Za-z0-9])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9])/,
  "match",
  includesAny("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
);

// sk-/sk_ prefixed API keys (router, model vendor, payment processor); a digit in the tail keeps names out.
export const skPrefixKey: Detector = {
  id: "sk_prefix_key",
  pack: "core",
  kind: "credential",
  hashScope: "match",
  match(value: string): string | undefined {
    if (!value.includes("sk-") && !value.includes("sk_")) return undefined;
    const re = /(?<![A-Za-z0-9-])sk[-_][A-Za-z0-9_-]{12,}/g;
    for (const m of value.matchAll(re)) if (/[0-9]/.test(m[0])) return m[0];
    return undefined;
  },
};

export const googleApiKey = regexDetector(
  "google_api_key",
  "credential",
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/,
  "match",
  includesAny("AIza"),
);

export const presignedUrl = regexDetector(
  "presigned_url",
  "credential",
  /[?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|AWSAccessKeyId|Signature)=[^&\s"']+/i,
  "value",
  includesAny("X-Amz-", "x-amz-", "Signature=", "AWSAccessKeyId="),
);

// scheme://user:password@host — connection strings; evaluated per whitespace token to stay linear.
export const urlUserinfo: Detector = {
  id: "url_userinfo",
  pack: "core",
  kind: "credential",
  hashScope: "value",
  match(value: string): string | undefined {
    if (!value.includes("://") || !value.includes("@")) return undefined;
    for (const tok of value.split(/\s+/)) {
      if (tok.length > 8192 || !tok.includes("://") || !tok.includes("@")) continue;
      const m = /[a-z][a-z0-9+.-]{0,31}:\/\/[^/:@\s]{1,256}:[^/@\s]{1,1024}@/i.exec(tok);
      if (m !== null) return tok;
    }
    return undefined;
  },
};

export const email = regexDetector(
  "email",
  "benign",
  /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}(?![A-Za-z0-9-])/,
  "match",
  includesAny("@"),
);

const OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
export const ipv4 = regexDetector(
  "ipv4",
  "benign",
  new RegExp(`(?<![0-9.])(?:${OCTET}\\.){3}${OCTET}(?![0-9.])`),
  "match",
  includesAny("."),
);

const H = "[0-9A-Fa-f]{1,4}";
export const ipv6 = regexDetector(
  "ipv6",
  "benign",
  new RegExp(
    `(?<![A-Za-z0-9:])(?:(?:${H}:){7}${H}|(?:${H}:){1,7}:${H}(?::${H}){0,6}|(?:${H}:){2,7}:|::${H}(?::${H}){1,6})(?![A-Za-z0-9:])`,
  ),
  "match",
  includesAny(":"),
);

// E.164 with a plus, or separator-delimited national numbers; bare digit runs never match.
export const phone = regexDetector(
  "phone",
  "benign",
  /(?<![\w/.-])(?:\+[0-9]{9,15}|(?:\+[0-9]{1,3}[\s.-]?)?(?:\([0-9]{2,4}\)|[0-9]{2,4})[\s.-][0-9]{3,4}[\s.-][0-9]{3,4})(?![\w])/,
  "match",
);

// Certificate armour is not exempted from the entropy measurement on the strength of a check that the block's
// decoded bytes look like an X.509 Certificate.

const TOKEN_RE = /[A-Za-z0-9+/=_.-]{20,}/g;
export const HIGH_ENTROPY_MIN_LEN = 20;
export const HIGH_ENTROPY_BITS = 4.0;

// Two shapes entropy alone says nothing about, both pure noise in practice: a key a bundler publishes into a
// browser bundle by convention, or an identifier — an OAuth client id, a user or login name, an application or account
// id — which names a party, not what it knows.
const PUBLISHED_KEY = /^(NEXT_PUBLIC_|PUBLIC_|VITE_)/i;
const PUBLIC_ID_KEY = /(^|_)(CLIENT_ID|USERNAME|USER|LOGIN|ACCOUNT_ID|APP_ID)$/i;
const CREDENTIAL_KEY = /(SECRET|PRIVATE|PASSWD|PASSWORD|SERVICE_ROLE|CREDENTIAL|TOKEN)/i;
// A URL's scheme, host and port are long and mixed by nature and say nothing; its path segments and query values are
// where a credential in a URL actually sits — a Discord or Teams webhook, an `?api_key=`.
const URL_ORIGIN = /^[a-z][a-z0-9+.-]{0,31}:\/\/[^/?#\s]*/i;
const URL_SEPARATORS = /[/?&#=;]+/;

function urlComponents(text: string): string[] {
  return URL_ORIGIN.test(text) ? text.replace(URL_ORIGIN, "").split(URL_SEPARATORS) : [text];
}

// Percent-encoding hides a credential from TOKEN_RE: `aaa111aaa%2Fbbb222bbb%2Fccc333ccc` breaks at every `%` and no
// piece reaches 20 characters, while the decoded value is one token.
const MAX_DECODE_ROUNDS = 3;

function scanComponents(value: string): string[] {
  const out: string[] = [];
  for (const part of urlComponents(value)) {
    out.push(part);
    let current = part;
    for (let round = 0; round < MAX_DECODE_ROUNDS && current.includes("%"); round += 1) {
      let decoded: string;
      try {
        decoded = decodeURIComponent(current);
      } catch {
        break;
      }
      if (decoded === current) break;
      out.push(...urlComponents(decoded));
      current = decoded;
    }
  }
  return out;
}

// A hyphenated, dotted or underscored compound is measured segment by segment: a UUID-suffixed node-group name or a
// versioned image tag is many short public identifiers joined up, and over the whole compound the joins themselves push
// the entropy past the bar.
const SEGMENT_SEPARATOR = /[-._]+/;

// One segment of a token that reads as a credential on its own: what `high_entropy` reports, and what a locator
// (collectors/k8s/podspec.ts) may not contain.
export function credentialSegment(token: string): boolean {
  return token
    .split(SEGMENT_SEPARATOR)
    .some(
      (s) =>
        s.length >= HIGH_ENTROPY_MIN_LEN &&
        /[A-Za-z]/.test(s) &&
        /[0-9]/.test(s) &&
        shannonEntropy(s) > HIGH_ENTROPY_BITS,
    );
}

// Tokens >= 20 chars mixing letters and digits with entropy > 4.0 bits/char. Hex never exceeds 4.0.
export const highEntropy: Detector = {
  id: "high_entropy",
  pack: "core",
  kind: "credential",
  hashScope: "match",
  match(value: string, ctx: ScanContext): string | undefined {
    const hint = ctx.hint;
    if (hint !== undefined && !CREDENTIAL_KEY.test(hint) && (PUBLISHED_KEY.test(hint) || PUBLIC_ID_KEY.test(hint)))
      return undefined;
    const trimmed = value.trim();
    for (const part of scanComponents(trimmed)) {
      for (const m of part.matchAll(TOKEN_RE)) {
        const tok = m[0];
        if (credentialSegment(tok)) return tok;
      }
    }
    return undefined;
  },
};

export const CORE_DETECTORS: readonly Detector[] = [
  awsAccessKeyId,
  awsSecretKey,
  jwt,
  pem,
  slackToken,
  githubToken,
  skPrefixKey,
  googleApiKey,
  presignedUrl,
  urlUserinfo,
  email,
  ipv4,
  ipv6,
  phone,
  highEntropy,
];
