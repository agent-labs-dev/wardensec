import type { Case as ConsoleCase, PreviewView } from "../console/model/cases.js";
import { caseWithoutNames, withoutNames } from "../console/model/decoy-case.js";
import type { EvidenceStore } from "../intel/store.js";
import { aboutDecoy, DECOY, WITH_DECOY } from "../model/decoy-words.js";
import type { EventRecord } from "../model/event.js";
import type { FindingId } from "../model/primitives.js";
import type { HandleTable } from "../normalise/handles.js";
import { quarantineString } from "../normalise/untrusted.js";
import type { Names } from "./case-names.js";

// A case that speaks of a decoy says so in its heading, so no other line of it may name the thing: not the timeline,
// the actors, the reach or a record (runbook R-23). A case that says no word about decoys names things as they are.

type Expand = Pick<HandleTable, "expand">;
type Touch = NonNullable<EventRecord["ember"]>[number];

// A call that named several things and a decoy among them. Which one is the decoy is not said, and none is named.
const BESIDE_DECOY = `something named in one call with ${DECOY}`;

interface Hidden {
  readonly words: string;
  /** Stands for the thing where its name would make an id. */
  readonly id: string;
}

// Where a call names what it is on, by the kind of decoy. A path that a call walks is no name.
const ASKED: Readonly<Record<Touch["kind"], readonly string[]>> = {
  access_key: ["userName"],
  role: ["roleArn", "roleName", "resourceArn"],
  parameter: ["name", "resourceArn"],
  secret: ["secretId", "SecretId", "resourceArn"],
  kms_key: ["keyId", "KeyId", "resourceArn"],
};
const ARN: Readonly<Record<Touch["kind"], RegExp>> = {
  access_key: /^arn:[^:]+:iam::\d*:user\//,
  role: /^arn:[^:]+:iam::\d*:role\//,
  parameter: /^arn:[^:]+:ssm:[^:]*:\d*:parameter\//,
  secret: /^arn:[^:]+:secretsmanager:[^:]*:\d*:secret:/,
  kms_key: /^arn:[^:]+:kms:[^:]*:\d*:key\//,
};

/** The one name a thing has under every handle: a role's ARN, its sessions and its bare name share it. */
function bareName(text: string): string | null {
  if (!text.startsWith("arn:")) return text.replace(/^\/+/, "") || null;
  const session = /^arn:[^:]+:sts::\d{12}:assumed-role\/([^/]+)/.exec(text)?.[1];
  const identity = /^arn:[^:]+:iam::\d{12}:(?:role|user)\/(?:.*\/)?([^/]+)$/.exec(text)?.[1];
  // Secrets Manager adds six characters to a secret's name in its ARN, and a call may give either.
  const stored = /^arn:[^:]+:secretsmanager:[^:]*:\d*:secret:(.+?)(?:-[A-Za-z0-9]{6})?$/.exec(text)?.[1];
  const other = /^arn:[^:]+:(?:ssm:[^:]*:\d*:parameter|kms:[^:]*:\d*:key)\/(.+)$/.exec(text)?.[1];
  return session ?? identity ?? stored ?? other ?? null;
}

const NONE: ReadonlyMap<string, Hidden> = new Map();
const CACHE = new WeakMap<EvidenceStore, ReadonlyMap<string, Hidden>>();

/** What this run's calls say the decoys are called, by bare name. */
function decoysOf(store: EvidenceStore, handles: Expand): ReadonlyMap<string, Hidden> {
  const held = CACHE.get(store);
  if (held !== undefined) return held;
  const out = new Map<string, Hidden>();
  const add = (name: string, hidden: Hidden): void => {
    // A name known for the decoy itself stays that, also when another call named it among others.
    if (name !== "" && (out.get(name)?.words ?? BESIDE_DECOY) === BESIDE_DECOY) out.set(name, hidden);
  };
  const textOf = (handle: unknown): string =>
    typeof handle === "string" ? String(handles.expand(handle)?.text ?? "") : "";
  for (const e of store.events.values()) {
    const caller = bareName(textOf(e.principal.handle));
    for (const { kind, h, via } of e.ember ?? []) {
      if (via === "caller") {
        if (caller !== null) add(caller, { words: WITH_DECOY, id: `decoy ${h}` });
        continue;
      }
      const asked = ASKED[kind].map((field) => textOf(e.request[field]));
      const listed = e.resources.map((r) => textOf(r.handle)).filter((text) => text.startsWith("arn:"));
      const named = (texts: string[]): string[] => [
        ...new Set(
          texts.flatMap((text) => (text.startsWith("arn:") && !ARN[kind].test(text) ? [] : (bareName(text) ?? []))),
        ),
      ];
      const on = [named(asked), named(listed)].find((names) => names.length > 0) ?? [];
      for (const [i, name] of on.entries()) {
        if (name === caller) continue;
        add(
          name,
          on.length === 1 ? { words: DECOY, id: `decoy ${h}` } : { words: BESIDE_DECOY, id: `beside ${h} ${i}` },
        );
      }
    }
  }
  CACHE.set(store, out);
  return out;
}

/** The decoys' names for a case that speaks of decoys, and none for any other. */
export function hiddenNames(findings: readonly string[], store: EvidenceStore, handles: Expand) {
  const speaks = findings.some((id) => {
    const f = store.findings.get(id as FindingId);
    return f !== undefined && aboutDecoy(f);
  });
  return speaks ? decoysOf(store, handles) : NONE;
}

/** The names that a case is drawn with. In one that speaks of decoys, every decoy says that it is one. */
export function caseNames(findings: readonly string[], store: EvidenceStore, handles: Expand): Names {
  const hidden = hiddenNames(findings, store, handles);
  if (hidden.size === 0) return handles;
  return {
    expand(handle) {
      const entry = handles.expand(handle);
      const decoy = entry === undefined ? undefined : hidden.get(bareName(String(entry.text)) ?? "");
      if (entry === undefined || decoy === undefined) return entry;
      const display = { ...entry.display, text: decoy.words, total: decoy.words.length, truncated: false };
      return { ...entry, text: quarantineString(decoy.id), display, words: decoy.words };
    },
  };
}

const words = (hidden: ReadonlyMap<string, Hidden>) => new Map([...hidden].map(([name, h]) => [name, h.words]));

/** A case that an earlier run stored, without the names of the decoys that this run knows. */
export const caseWithoutDecoys = (view: ConsoleCase, store: EvidenceStore, handles: Expand): ConsoleCase =>
  caseWithoutNames(view, words(hiddenNames(view.findings, store, handles)));

/** The preview of a case's plan without them. Nobody can sign a preview, so it need not say which thing it means. */
export const previewWithoutDecoys = (p: PreviewView, of: ConsoleCase, store: EvidenceStore, handles: Expand) =>
  withoutNames(p, words(hiddenNames(of.findings, store, handles)));
