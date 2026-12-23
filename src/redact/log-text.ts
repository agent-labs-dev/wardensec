import { stripVTControlCharacters } from "node:util";

type Pattern = readonly [RegExp, string];

const PATTERNS: readonly Pattern[] = [
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED:aws_access_key_id]"],
  [/(secret[^\n]{0,24}?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi, "$1[REDACTED:aws_secret_key]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "[REDACTED:jwt]"],
  [/-----BEGIN [A-Z ]+-----[\s\S]*?(?:-----END [A-Z ]+-----|$)/g, "[REDACTED:pem]"],
  [/\bxox[abprs]-[A-Za-z0-9-]{8,}/g, "[REDACTED:slack_token]"],
  [/https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g, "[REDACTED:slack_webhook]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, "[REDACTED:github_token]"],
  [/\bsk-[A-Za-z0-9_-]{12,}/g, "[REDACTED:sk_prefix_key]"],
  [/\bAIza[0-9A-Za-z_-]{35}/g, "[REDACTED:google_api_key]"],
  [
    /([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|Signature)=)[^&\s"']+/gi,
    "$1[REDACTED:presigned_url]",
  ],
  [/(:\/\/)[^\s/:@]+:[^\s/@]+@/g, "$1[REDACTED:url_userinfo]@"],
  [/\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/g, "$1[REDACTED:authorization]"],
];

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

// Tokens >= 32 chars with upper, lower and digits and entropy > 4.0 bits/char: base64-shaped secrets. Hex (<= 4.0 by
// construction) and ULIDs (26 chars) never match.
function redactHighEntropy(s: string): string {
  return s.replace(/[A-Za-z0-9+/=_-]{32,}/g, (tok) => {
    const mixed = /[a-z]/.test(tok) && /[A-Z]/.test(tok) && /[0-9]/.test(tok);
    return mixed && shannonEntropy(tok) > 4.0 ? "[REDACTED:high_entropy]" : tok;
  });
}

export function redactString(s: string): string {
  let out = s;
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return redactHighEntropy(out);
}

// Provider text crosses an authenticated diagnostic surface as plain, bounded data.
export function awsMessageLine(raw: string): string {
  const bounded = raw.slice(0, 64 * 1024);
  const printable = stripVTControlCharacters(bounded)
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/\p{Cf}/gu, "")
    .replace(/\s+/gu, " ")
    .trim();
  const characters = Array.from(redactString(printable));
  if (characters.length <= 600 && raw.length === bounded.length) return characters.join("");
  return `${characters.slice(0, 599).join("")}…`;
}
