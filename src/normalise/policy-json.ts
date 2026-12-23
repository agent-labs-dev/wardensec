import { parseStrict } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import type { JsonValue } from "../model/index.js";
import { canonicalJson } from "./canonical.js";
import type { KeyedHasher } from "./handles.js";

// Some IAM reads return a URI-encoded document. A percent escape in valid JSON belongs to the policy.
export function parsePolicyJson(text: string): unknown {
  try {
    return parseUnknown(text);
  } catch (error) {
    if (!text.includes("%")) throw error;
    return parseUnknown(decodeURIComponent(text));
  }
}

// Commit the complete document before the IAM projection drops or rewrites any
// fields. Reject duplicate keys, including in URI-encoded policy documents.
export function policyDocumentKey(doc: unknown, keyed: KeyedHasher) {
  try {
    let text = typeof doc === "string" ? doc : JSON.stringify(doc);
    if (!text) return undefined;
    if (text.trimStart().startsWith("%")) text = decodeURIComponent(text);
    const parsed = parseStrict(text);
    if (!parsed.ok || !parsed.value || typeof parsed.value !== "object" || Array.isArray(parsed.value))
      return undefined;
    return keyed(canonicalJson(parsed.value as JsonValue));
  } catch {
    return undefined;
  }
}
