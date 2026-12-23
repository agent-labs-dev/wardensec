import {
  DescribeKeyCommand,
  GetKeyPolicyCommand,
  GetKeyRotationStatusCommand,
  type KMSClient,
  ListAliasesCommand,
  ListGrantsCommand,
  ListKeysCommand,
  ListResourceTagsCommand,
} from "@aws-sdk/client-kms";
import { z } from "zod";
import {
  type AccountId,
  type ApiName,
  type IamAction,
  type KeyedHash,
  type Region,
  sha256Hex,
} from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import type { DenialCause } from "./errors.js";
import { withoutMetadata } from "./json.js";
import {
  absorb,
  callOnce,
  FANOUT_HALTING,
  outsideAllowSet,
  type PageEnvelope,
  type PaginateOutcome,
  pageMarker,
  paginate,
  type RequestParams,
  rawPage,
  type SingleSpec,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// kms collector (catalog): ListKeys, DescribeKey, ListAliases, GetKeyPolicy, ListGrants, ListResourceTags per account ×
// region, plus GetKeyRotationStatus where KMS supports it (the RotationEnabled material of kms.key).

export const LIST_KEYS_LIMIT = 1000;
export const LIST_ALIASES_LIMIT = 100;
export const LIST_GRANTS_LIMIT = 100;
export const LIST_TAGS_LIMIT = 50;

// The one client this collector needs, named structurally; the run's AwsClientFactory satisfies it.
export interface KmsClientFactory {
  kms(account: AccountId, region: Region): KMSClient;
}

export interface KmsDeps {
  clients: KmsClientFactory;
  // The run's keyed hasher, the one evidence carries as `stable_id_h`, so a declared gap names its members in the form
  // the differ joins on: the refused keys are held, their neighbours resolve.
  keyed: (value: string) => KeyedHash;
}

export type KeyRead = "describe" | "policy" | "grants" | "tags" | "rotation";

// ok: read. denied: AccessDenied — per key this is what a key policy without the IAM delegation looks like.
export type ReadStatus = "ok" | "denied" | "failed" | "not_found" | "not_applicable" | "unread";

export interface KeySummary {
  key_id: string;
  arn: string | null;
  key_manager: string | null;
  key_usage: string | null;
  key_state: string | null;
  reads: Record<KeyRead, ReadStatus>;
}

export interface KmsCounts {
  keys: number;
  keys_described: number;
  aliases: number;
  grants: number;
  tags: number;
}

export interface KmsResult extends CollectorResult {
  keys: KeySummary[];
  counts: KmsCounts;
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Marked = { Truncated: z.boolean().optional(), NextMarker: z.string().optional() };
const KeysPage = z.looseObject({
  Keys: z.array(z.looseObject({ KeyId: z.string().optional(), KeyArn: z.string().optional() })).optional(),
  ...Marked,
});
type KeysPage = z.infer<typeof KeysPage>;
const KeyMetadata = z.looseObject({
  KeyId: z.string().optional(),
  Arn: z.string().optional(),
  KeyManager: z.string().optional(),
  KeyUsage: z.string().optional(),
  KeySpec: z.string().optional(),
  KeyState: z.string().optional(),
  Origin: z.string().optional(),
  CustomKeyStoreId: z.string().optional(),
});
type KeyMetadata = z.infer<typeof KeyMetadata>;
const Described = z.looseObject({ KeyMetadata: KeyMetadata.optional() });
const KeyPolicy = z.looseObject({ Policy: z.string().optional(), PolicyName: z.string().optional() });
const GrantsPage = z.looseObject({ Grants: z.array(z.looseObject({})).optional(), ...Marked });
type GrantsPage = z.infer<typeof GrantsPage>;
const TagsPage = z.looseObject({ Tags: z.array(z.looseObject({})).optional(), ...Marked });
type TagsPage = z.infer<typeof TagsPage>;
const RotationStatus = z.looseObject({ KeyRotationEnabled: z.boolean().optional() });
const AliasesPage = z.looseObject({ Aliases: z.array(z.looseObject({})).optional(), ...Marked });
type AliasesPage = z.infer<typeof AliasesPage>;

// The whole kms flow is a fan-out over keys, so FANOUT_HALTING (paginate.ts) governs its lists as well.
const HALTING = FANOUT_HALTING;

function marker(out: { Truncated?: boolean | undefined; NextMarker?: string | undefined }) {
  return pageMarker(out.Truncated, out.NextMarker);
}

// GetKeyRotationStatus is UnsupportedOperation for every other kind of key (asymmetric, HMAC, imported material, custom
// key stores); asking would only put a spurious error on the receipt.
export function rotationReadable(m: {
  KeyManager?: string | undefined;
  KeySpec?: string | undefined;
  Origin?: string | undefined;
  CustomKeyStoreId?: string | undefined;
}): boolean {
  return (
    m.KeyManager === "CUSTOMER" &&
    m.KeySpec === "SYMMETRIC_DEFAULT" &&
    m.Origin === "AWS_KMS" &&
    m.CustomKeyStoreId === undefined
  );
}

function unread(): Record<KeyRead, ReadStatus> {
  return { describe: "unread", policy: "unread", grants: "unread", tags: "unread", rotation: "unread" };
}

export async function collectKms(ctx: ScopeContext, deps: KmsDeps, sink: PageSink): Promise<KmsResult> {
  if (ctx.region === "global") throw new RangeError("kms runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.kms(ctx.account, region);
  const receipt = new ReceiptBuilder("kms", { account: ctx.account, region }, ctx.clock);
  const bucket = `kms/${ctx.account}/${region}`;
  const pageNo = new Map<ApiName, number>();
  // Pages are numbered per API within the scope so per-key single calls stay distinguishable.
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("kms", ctx, { api, request }, { ...env, page: n }));
  };
  const counts: KmsCounts = { keys: 0, keys_described: 0, aliases: 0, grants: 0, tags: 0 };
  const keys: KeySummary[] = [];
  let halted: StopReason | undefined;

  // Per-key denials by API, and why.
  const denials = new Map<ApiName, { action: IamAction; asked: number; denied: number; causes: Set<DenialCause> }>();
  const entry = (api: ApiName, action: IamAction) => {
    const d = denials.get(api) ?? { action, asked: 0, denied: 0, causes: new Set<DenialCause>() };
    denials.set(api, d);
    return d;
  };
  const ask = (api: ApiName, action: IamAction): void => {
    entry(api, action).asked += 1;
  };
  const noteDenial = (api: ApiName, action: IamAction, cause: DenialCause): void => {
    const d = entry(api, action);
    d.denied += 1;
    d.causes.add(cause);
  };
  // Keys whose own policy refused a read, counted for the declared gap: the denominator is the point.
  const refusedKeys = new Set<string>();
  // The layers whose refusal is the estate's, not Warden's allow set falling short (graded below).
  const refused = new Set<DenialCause>(["ResourcePolicy", "ScpDeny"]);
  const refusedBy = (outcome: PaginateOutcome): boolean =>
    outcome.stop === "AccessDenied" && outcome.cause !== undefined && refused.has(outcome.cause);
  // Folds a per-key outcome into the receipt and decides whether the fan-out goes on.
  const settle = (outcome: PaginateOutcome, api: ApiName, action?: IamAction, keyId?: string): ReadStatus => {
    if (outcome.stop === undefined) return "ok";
    if (outcome.stop === "NotFound") {
      // The key vanished between ListKeys and this read; nothing is left unread.
      receipt.error(api, outcome.code ?? "NotFoundException");
      return "not_found";
    }
    const byResource = refusedBy(outcome);
    if (byResource) {
      // Nothing about Warden's allow set is in question and nothing about the scope's completeness either: the
      // refusal is the key's, and the key goes into the declared gap below, so the receipt stays OK and its pagination
      // counts as drained even when the refused read was one of the key's own lists.
    } else {
      absorb(receipt, outcome);
    }
    if (HALTING.has(outcome.stop)) halted = outcome.stop;
    if (outcome.stop !== "AccessDenied") return "failed";
    if (action !== undefined && !outsideAllowSet(outcome)) noteDenial(api, action, outcome.cause ?? "Unknown");
    if (keyId !== undefined && byResource) refusedKeys.add(keyId);
    return "denied";
  };
  // The key itself is counted on its ListKeys page; a per-key read adds no item of its own.
  const single = async <O extends object>(
    spec: SingleSpec<O>,
    action: IamAction,
    onOk: (env: PageEnvelope<O>) => Promise<void>,
    keyId?: string,
  ): Promise<ReadStatus> => {
    ask(spec.api, action);
    const r = await callOnce(ctx, receipt, { ...spec, items: () => 0, expectNotFound: true });
    if (r.ok) {
      await onOk(r.env);
      return "ok";
    }
    return settle(
      {
        pages: 0,
        items: 0,
        bytes: 0,
        // A one-shot read has no pagination to leave undrained, so a denial on one key does not make the scope
        // incomplete — and reporting that it did blocked every RESOLVED transition in the region (rolls aggregates from
        // exhausted receipts only).
        exhausted: !HALTING.has(r.stop),
        stop: r.stop,
        ...(r.code !== undefined ? { code: r.code } : {}),
        ...(r.cause !== undefined ? { cause: r.cause } : {}),
      },
      spec.api,
      action,
      keyId,
    );
  };

  // 1. ListKeys: the primary read; denied ⇒ FAILED(AccessDenied). The scope is unread either way; which layer refused
  // decides what the receipt asks for, as it does per key: an SCP's explicit deny names no action, since the widening
  // that would prescribe is a no-op.
  const listRequest: RequestParams = { Limit: LIST_KEYS_LIMIT };
  const listed: { KeyId: string; KeyArn: string | null }[] = [];
  const listOutcome = await paginate<KeysPage>(
    ctx,
    receipt,
    {
      api: "kms:ListKeys",
      bucket,
      request: listRequest,
      send: async (m) => KeysPage.parse(await client.send(new ListKeysCommand({ Limit: LIST_KEYS_LIMIT, Marker: m }))),
      nextToken: marker,
      rejectRepeatedTokens: true,
      items: (o) => o.Keys?.length ?? 0,
    },
    async (env) => {
      for (const k of env.out.Keys ?? [])
        if (k.KeyId !== undefined) listed.push({ KeyId: k.KeyId, KeyArn: k.KeyArn ?? null });
      await emit("kms:ListKeys", listRequest, env);
    },
  );
  absorb(receipt, listOutcome, { primary: true, action: "kms:ListKeys" });
  counts.keys = listed.length;
  if (receipt.isFailed) return { receipt: receipt.finish(), keys, counts };
  if (listOutcome.stop !== undefined && HALTING.has(listOutcome.stop)) halted = listOutcome.stop;

  // 2. ListAliases: one region-wide list, independent of the keys.
  if (halted === undefined) {
    const aliasRequest: RequestParams = { Limit: LIST_ALIASES_LIMIT };
    const aliases = await paginate<AliasesPage>(
      ctx,
      receipt,
      {
        api: "kms:ListAliases",
        bucket,
        request: aliasRequest,
        send: async (m) =>
          AliasesPage.parse(await client.send(new ListAliasesCommand({ Limit: LIST_ALIASES_LIMIT, Marker: m }))),
        nextToken: marker,
        rejectRepeatedTokens: true,
        items: (o) => o.Aliases?.length ?? 0,
      },
      async (env) => {
        counts.aliases += env.out.Aliases?.length ?? 0;
        await emit("kms:ListAliases", aliasRequest, env);
      },
    );
    absorb(receipt, aliases, { action: "kms:ListAliases" });
    if (aliases.stop !== undefined && HALTING.has(aliases.stop)) halted = aliases.stop;
  }

  const listGrants = async (keyId: string): Promise<ReadStatus> => {
    const request: RequestParams = { Limit: LIST_GRANTS_LIMIT };
    ask("kms:ListGrants", "kms:ListGrants");
    const outcome = await paginate<GrantsPage>(
      ctx,
      receipt,
      {
        api: "kms:ListGrants",
        bucket,
        request,
        send: async (m) =>
          GrantsPage.parse(
            await client.send(new ListGrantsCommand({ KeyId: keyId, Limit: LIST_GRANTS_LIMIT, Marker: m })),
          ),
        nextToken: marker,
        rejectRepeatedTokens: true,
        items: (o) => o.Grants?.length ?? 0,
        body: (o) => ({ ...withoutMetadata(o), KeyId: keyId }),
        expectNotFound: true,
      },
      async (env) => {
        counts.grants += env.out.Grants?.length ?? 0;
        await emit("kms:ListGrants", request, env);
      },
    );
    return settle(outcome, "kms:ListGrants", "kms:ListGrants", keyId);
  };

  const listTags = async (keyId: string): Promise<ReadStatus> => {
    const request: RequestParams = { Limit: LIST_TAGS_LIMIT };
    ask("kms:ListResourceTags", "kms:ListResourceTags");
    const outcome = await paginate<TagsPage>(
      ctx,
      receipt,
      {
        api: "kms:ListResourceTags",
        bucket,
        request,
        send: async (m) =>
          TagsPage.parse(
            await client.send(new ListResourceTagsCommand({ KeyId: keyId, Limit: LIST_TAGS_LIMIT, Marker: m })),
          ),
        nextToken: marker,
        rejectRepeatedTokens: true,
        // Tags are attributes of the key counted on its ListKeys page, not items.
        items: () => 0,
        body: (o) => ({ ...withoutMetadata(o), KeyId: keyId }),
        expectNotFound: true,
      },
      async (env) => {
        counts.tags += env.out.Tags?.length ?? 0;
        await emit("kms:ListResourceTags", request, env);
      },
    );
    return settle(outcome, "kms:ListResourceTags", "kms:ListResourceTags", keyId);
  };

  // 3. Per-key fan-out: DescribeKey, then for customer keys GetKeyPolicy, ListGrants, ListResourceTags and
  //    GetKeyRotationStatus. A halt leaves the remaining keys `unread` under a PARTIAL receipt.
  for (const k of listed) {
    const summary: KeySummary = {
      key_id: k.KeyId,
      arn: k.KeyArn,
      key_manager: null,
      key_usage: null,
      key_state: null,
      reads: unread(),
    };
    keys.push(summary);
    if (halted !== undefined) continue;
    if (ctx.budget.api_calls.remaining === 0) {
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      halted = "ApiBudget";
      continue;
    }
    let metadata: KeyMetadata | undefined;
    summary.reads.describe = await single(
      {
        api: "kms:DescribeKey",
        bucket,
        request: {},
        send: async () => Described.parse(await client.send(new DescribeKeyCommand({ KeyId: k.KeyId }))),
      },
      "kms:DescribeKey",
      async (env) => {
        metadata = env.out.KeyMetadata;
        await emit("kms:DescribeKey", {}, env);
      },
      k.KeyId,
    );
    if (summary.reads.describe !== "ok") continue;
    if (metadata === undefined) {
      receipt.error("kms:DescribeKey", "MalformedResponse");
      receipt.partial("PaginationIncomplete");
      summary.reads.describe = "failed";
      continue;
    }
    const m = metadata;
    counts.keys_described += 1;
    summary.arn = m.Arn ?? summary.arn;
    summary.key_manager = m.KeyManager ?? null;
    summary.key_usage = m.KeyUsage ?? null;
    summary.key_state = m.KeyState ?? null;
    if (m.KeyManager === "AWS") {
      summary.reads.policy = "not_applicable";
      summary.reads.grants = "not_applicable";
      summary.reads.tags = "not_applicable";
      summary.reads.rotation = "not_applicable";
      continue;
    }
    const reads: [KeyRead, () => Promise<ReadStatus>][] = [
      [
        "policy",
        () =>
          single(
            {
              api: "kms:GetKeyPolicy",
              bucket,
              request: {},
              send: async () =>
                KeyPolicy.parse(await client.send(new GetKeyPolicyCommand({ KeyId: k.KeyId, PolicyName: "default" }))),
              body: (o) => ({ ...withoutMetadata(o), KeyId: k.KeyId }),
            },
            "kms:GetKeyPolicy",
            (env) => emit("kms:GetKeyPolicy", {}, env),
            k.KeyId,
          ),
      ],
      ["grants", () => listGrants(k.KeyId)],
      ["tags", () => listTags(k.KeyId)],
      [
        "rotation",
        () =>
          rotationReadable(m)
            ? single(
                {
                  api: "kms:GetKeyRotationStatus",
                  bucket,
                  request: {},
                  send: async () =>
                    RotationStatus.parse(await client.send(new GetKeyRotationStatusCommand({ KeyId: k.KeyId }))),
                  body: (o) => ({ ...withoutMetadata(o), KeyId: k.KeyId }),
                },
                "kms:GetKeyRotationStatus",
                (env) => emit("kms:GetKeyRotationStatus", {}, env),
                k.KeyId,
              )
            : Promise.resolve<ReadStatus>("not_applicable"),
      ],
    ];
    for (const [read, run] of reads) {
      if (halted !== undefined) break;
      summary.reads[read] = await run();
    }
  }

  // What AWS said refused the read decides what it means.
  for (const d of denials.values()) {
    if (d.denied === 0) continue;
    const named = [...d.causes].filter((c) => c !== "Unknown");
    if (named.length > 0) {
      // AWS named the layer for at least one of them. If any was Warden's own policy, the action stands.
      if (named.some((c) => !refused.has(c))) receipt.deniedAction(d.action);
      continue;
    }
    // Nothing AWS said could be parsed.
    if (d.asked > 0 && d.denied === d.asked) receipt.deniedAction(d.action);
  }
  if (refusedKeys.size > 0) {
    const refusedIds = [...refusedKeys].sort();
    receipt.declared({
      code: "KeyPolicyRefusedRead",
      subject: "keys",
      counted: refusedKeys.size,
      total: listed.length,
      members_hash: sha256Hex(refusedIds.join(",")),
      members: refusedIds.map((id) => deps.keyed(id)),
    });
  }

  return { receipt: receipt.finish(), keys, counts };
}
