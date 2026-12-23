import { MODEL_HANDLE_PREFIX } from "../model/primitives.js";

// free-text denylist: what a model-authored string may never carry.

export type DenylistCode =
  | "URL"
  | "MENTION"
  | "ANGLE_BRACKET"
  | "BACKTICK"
  | "FENCE"
  | "DIGIT_RUN"
  | "SLACK_CONTROL"
  | "UNKNOWN_HANDLE"
  | "CONTROL_CHAR";

export interface DenylistHit {
  code: DenylistCode;
  detail: string;
}

const CHECKS: readonly (readonly [DenylistCode, RegExp])[] = [
  ["FENCE", /```/],
  ["BACKTICK", /`/],
  ["URL", /[a-z][a-z0-9+.-]*:\/\/|\bwww\./i],
  ["SLACK_CONTROL", /<[@!#]|&lt;[@!#]/],
  ["ANGLE_BRACKET", /[<>]/],
  ["MENTION", /@/],
  ["DIGIT_RUN", /[0-9]{12,}/],
  ["CONTROL_CHAR", /[\p{Cc}\p{Cf}]/u],
];

const HANDLE_TOKEN = /\b(?:STR#[0-9]+|res-[0-9]+|user-[0-9]+|acct-[A-Z]+)\b/g;

// `handles` is the run's side table; a handle the model invented is as bad as a name it leaked.
export function denylistHits(text: string, handles?: ReadonlySet<string>): DenylistHit[] {
  const hits: DenylistHit[] = [];
  for (const [code, re] of CHECKS) {
    const m = re.exec(text);
    if (m) hits.push({ code, detail: m[0] });
  }
  if (handles !== undefined) {
    for (const h of text.match(HANDLE_TOKEN) ?? []) {
      if (!handles.has(h)) hits.push({ code: "UNKNOWN_HANDLE", detail: h });
    }
  }
  return hits;
}

// A model payload string is a handle, an evidence/finding/group id or a static rule title (placement).
export function isModelSafeString(s: string, staticTitles: ReadonlySet<string>): boolean {
  return MODEL_HANDLE_PREFIX.test(s) || staticTitles.has(s);
}
