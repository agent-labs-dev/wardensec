import { ACT12_MARK } from "../judge/plan.js";
import { readTarget } from "../parse.js";
import { EKS_USERNAME, K8S_NAME } from "../session-policy.js";
import { EKS_POLICY, MAX_EKS_POLICIES } from "../tags.js";
import type { Clock, Hand, Obj } from "./common.js";
import {
  ENTRY_OPS,
  hold,
  inverseOf,
  object,
  protectedTarget,
  requireState,
  same,
  verifiedWrites,
} from "./containment.js";

interface Entry {
  accessEntryArn: string;
  principalArn: string;
  type: string | null;
  username: string | null;
  kubernetesGroups: readonly string[];
  tags: Readonly<Record<string, string>>;
}
type Policy = { policyArn: string; scopeType: string; namespaces: readonly string[] };
export interface EntryApi {
  describeEntry(): Promise<Entry>;
  listPolicies(token: string | null): Promise<{ items: readonly Policy[] | null; next: string | null }>;
  tagEntry(value: string | null): Promise<void>;
  updateEntry(username: string, groups: readonly string[]): Promise<void>;
  changePolicy(arn: string, scope: { type: string; namespaces: readonly string[] } | null): Promise<void>;
}
type Reader = Pick<EntryApi, "describeEntry" | "listPolicies">;
interface Ports extends Clock {
  target: Obj;
  intent: (step: number) => Obj | undefined;
  reader: Reader;
  writer: (c: Obj) => Omit<EntryApi, keyof Reader>;
}

function target(t: Obj) {
  const checked = readTarget(t);
  requireState(
    checked.type === "eks.access_entry" &&
      !protectedTarget(t) &&
      String(t.arn).includes(`:eks:${t.region}:${t.account}:access-entry/${t.cluster}/`),
    "ProtectedTarget",
  );
}

function names(username: unknown, groups: unknown): asserts username is string {
  requireState(
    typeof username === "string" &&
      EKS_USERNAME.test(username) &&
      Array.isArray(groups) &&
      groups.length <= 32 &&
      groups.every((g) => typeof g === "string" && K8S_NAME.test(g)) &&
      JSON.stringify([username, groups]).length < 1300,
    "EntryNotRestorable",
  );
}
/**
 * Our own markers protect an entry until an act holds it. Afterwards anyone who can tag it could add one to stop the
 * act seeing, keeping or undoing its hold, so `held` skips them: the act's hold tag, or true once it has written.
 */
async function current(r: Reader, t: Obj, held: string | boolean = false) {
  target(t);
  const e = await r.describeEntry();
  requireState(e.accessEntryArn === t.arn && e.principalArn === t.principal_arn, "TargetIdentityChanged");
  const ours =
    Object.hasOwn(e.tags, "wardensec:install") ||
    e.kubernetesGroups.some((g) => /^wardensec/i.test(g)) ||
    /^wardensec(?!-suspended:[0-9a-f]{12}$)/i.test(e.username ?? "");
  requireState(
    e.type === "STANDARD" && (!ours || held === true || (held !== false && e.tags[hold] === held)),
    "ProtectedTarget",
  );
  names(e.username, e.kubernetesGroups);
  return { Username: e.username, KubernetesGroups: [...e.kubernetesGroups].sort(), Marker: e.tags[hold] ?? null };
}
export async function entryIdentity(r: Reader, t: Obj, written: boolean) {
  await current(r, t, written);
  return String(t.arn);
}

function checkedPolicies(items: readonly Policy[]) {
  requireState(
    items.length <= MAX_EKS_POLICIES && new Set(items.map((i) => i.policyArn)).size === items.length,
    "PoliciesNotRestorable",
  );
  return items
    .map(({ policyArn, scopeType, namespaces }) => {
      requireState(
        EKS_POLICY.test(policyArn) &&
          Array.isArray(namespaces) &&
          namespaces.length <= 64 &&
          namespaces.every((n) => typeof n === "string" && /^[a-z0-9*-]{1,63}$/.test(n)) &&
          (scopeType === "cluster" ? !namespaces.length : scopeType === "namespace" && namespaces.length > 0),
        "PoliciesNotRestorable",
      );
      return { policyArn, scopeType, namespaces: [...namespaces].sort() };
    })
    .sort((a, b) => (a.policyArn < b.policyArn ? -1 : 1));
}

async function policies(r: Reader) {
  const items: Policy[] = [];
  const seen = new Set<string>();
  let token: string | null = null;
  do {
    const page = await r.listPolicies(token);
    requireState(Array.isArray(page.items), "EntryPoliciesUnread");
    items.push(...page.items);
    token = page.next;
    requireState(
      items.length <= MAX_EKS_POLICIES &&
        seen.size < 8 &&
        (token === null || (typeof token === "string" && token.length && !seen.has(token))),
      "PoliciesNotRestorable",
    );
    if (token !== null) seen.add(token);
  } while (token !== null);
  return checkedPolicies(items);
}

export function entryHand(p: Ports): Hand {
  const t = p.target;
  const live = (held: string | boolean) => current(p.reader, t, held);
  /** A later send of a step this act already wrote ahead under another session. Its first send passed every check. */
  function again(c: Obj) {
    const first = p.intent(Number(c.step))?.session;
    return object(first) && object(c.session) && first.access_key_id !== c.session.access_key_id;
  }
  function check(c: Obj) {
    target(t);
    const n = Number(c.step);
    const undo = c.op === ENTRY_OPS[5 - n];
    const params: Obj[] = [
      { Key: hold, Value: ACT12_MARK },
      { Username: `wardensec-suspended:${ACT12_MARK}`, KubernetesGroups: [] },
      { All: true },
    ];
    requireState(
      [0, 1, 2].includes(n) &&
        c.step === n &&
        (undo || c.op === ENTRY_OPS[n]) &&
        c.account === t.account &&
        c.region === t.region &&
        c.resource_arn === t.arn &&
        same(c.params, undo ? {} : (params[n] as Obj)),
    );
    return { n, undo };
  }
  function bound(h: string, c: Obj) {
    const { n, undo } = check(c);
    const marker = h.slice(0, 12);
    const prior = c.recorded_prior;
    requireState(object(prior) && prior.Entry === t.arn && /^[0-9a-f]{12}$/.test(marker), "PriorUnread");
    return { n, undo, marker, suspended: `wardensec-suspended:${marker}`, prior };
  }
  async function state(h: string, c: Obj) {
    const { n, undo, marker, suspended, prior } = bound(h, c);
    const e = await live(undo || again(c) || marker);
    if (n === 0) {
      requireState(prior.Marker === null && (e.Marker === null || e.Marker === marker), "EntryHoldChanged");
      if (undo) {
        // Without a disassociation intent this act never touched policies. Preserve any concurrent edits.
        const restored = await policies(p.reader);
        requireState(
          prior.Username === e.Username &&
            same(prior.KubernetesGroups, e.KubernetesGroups) &&
            (!p.intent(2) || same(prior.Policies, restored)),
          "EntryRestoreUnverified",
        );
      }
      const to = undo ? null : marker;
      return { done: e.Marker === to, send: () => p.writer(c).tagEntry(to) };
    }
    requireState(e.Marker === marker, "EntryHoldChanged");
    const held = e.Username === suspended && e.KubernetesGroups.length === 0;
    if (n === 1) {
      names(prior.Username, prior.KubernetesGroups);
      const original = e.Username === prior.Username && same(prior.KubernetesGroups, e.KubernetesGroups);
      requireState(held || original, "EntryStateChanged");
      const user = undo ? prior.Username : suspended;
      const groups = undo ? (prior.KubernetesGroups as string[]) : [];
      return { done: undo ? original : held, send: () => p.writer(c).updateEntry(user, groups) };
    }
    requireState(held && Array.isArray(prior.Policies), "EntryStateChanged");
    const before = checkedPolicies(prior.Policies);
    requireState(
      same(
        prior.PolicyArns,
        before.map((b) => b.policyArn),
      ),
      "PriorUnread",
    );
    const now = await policies(p.reader);
    requireState(
      now.every((x) => before.some((b) => same(x, b))),
      "EntryPoliciesChanged",
    );
    const missing = before.filter((b) => !now.some((x) => x.policyArn === b.policyArn));
    const changes = undo ? missing : now;
    return {
      done: changes.length === 0,
      async send() {
        let sent = false;
        try {
          for (const x of changes) {
            const check = await live(marker);
            requireState(
              check.Marker === marker && check.Username === suspended && !check.KubernetesGroups.length,
              "EntryHoldChanged",
            );
            await p.writer(c).changePolicy(x.policyArn, undo ? { type: x.scopeType, namespaces: x.namespaces } : null);
            sent = true;
          }
        } catch (err) {
          if (sent) throw new Error("Policy reversal may be partial");
          throw err;
        }
      },
    };
  }
  return {
    ...verifiedWrites(p, "Entry", state),
    async observe(h, c) {
      // A missing earlier effect must not hide which other effects remain. Writes still verify the whole transition.
      const { n, undo, marker, suspended } = bound(h, c);
      if (undo) return (await state(h, c)).done ? "effect" : "none";
      const e = await live(true);
      if (n === 0) return e.Marker === marker ? "effect" : "none";
      if (n === 1) return e.Username === suspended && !e.KubernetesGroups.length ? "effect" : "none";
      return (await policies(p.reader)).length === 0 ? "effect" : "none";
    },
    async prior(h, d): Promise<Obj> {
      const { n, undo } = check({ ...d });
      requireState(!undo);
      const marker = h.slice(0, 12);
      const e = await live(marker);
      const Entry = String(t.arn);
      if (n === 0) {
        requireState(e.Marker === null && !e.Username.startsWith("wardensec-suspended:"), "EntryAlreadyHeld");
        return { Entry, ...e, Policies: await policies(p.reader) };
      }
      requireState(e.Marker === marker, "EntryHoldChanged");
      if (n === 1) return { Entry, Username: e.Username, KubernetesGroups: e.KubernetesGroups };
      requireState(e.Username === `wardensec-suspended:${marker}` && !e.KubernetesGroups.length, "EntryStateChanged");
      const initial = p.intent(0);
      const prior = initial?.recorded_prior;
      requireState(initial?.op === "tag_access_entry" && object(prior) && prior.Entry === Entry, "PriorUnread");
      const Policies = await policies(p.reader);
      requireState(same(prior.Policies, Policies), "EntryPoliciesChanged");
      return { Entry, Policies, PolicyArns: Policies.map((x) => x.policyArn) };
    },
    inverse(_h, c) {
      const { n, undo } = check(c);
      requireState(!undo);
      if (
        n === 2 &&
        object(c.recorded_prior) &&
        same(c.recorded_prior.PolicyArns, []) &&
        same(c.recorded_prior.Policies, [])
      )
        return null;
      return inverseOf(c, ENTRY_OPS[5 - n] as string);
    },
  };
}

export async function observeEntry(reader: Reader, t: Obj): Promise<Obj | null> {
  const e = await current(reader, t);
  if (e.Marker !== null || e.Username.startsWith("wardensec-suspended:")) return null;
  return { username: e.Username, groups: e.KubernetesGroups, policies: await policies(reader) };
}
