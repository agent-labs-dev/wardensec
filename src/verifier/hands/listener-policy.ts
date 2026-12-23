import type { RefusalCode } from "../actions/table.js";
import {
  LISTENER_ARN,
  listenerConfig,
  listenerFindingKey,
  listenerKind,
  SSL_POLICY,
  UNMANAGED_LISTENER_TAG,
} from "../actions/table.js";
import type { CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Clock, type Hand, type Obj, readBackLoop } from "./common.js";

export const LISTENER_OPS = Object.freeze(["set_listener_policy", "restore_listener_policy"] as const);

export interface ListenerPolicyReader {
  describeListener(arn: string): Promise<{
    readonly arn: string;
    readonly balance: string;
    readonly protocol: string;
    readonly policy: string | null;
    readonly mtls: string | null;
  } | null>;
  describeTags(arns: readonly string[]): Promise<
    readonly {
      readonly arn: string;
      readonly tags: readonly { readonly key: string; readonly value: string }[];
    }[]
  >;
  describeSslPolicy(name: string): Promise<{
    readonly kinds: readonly string[];
    readonly protocols: readonly string[];
    readonly ciphers: readonly string[];
  } | null>;
  describeTargetGroups(
    arn: string,
    marker: string | null,
  ): Promise<{
    readonly items: readonly { readonly arn: string; readonly protocol: string | null }[];
    readonly next: string | null;
  }>;
  describeTargetHealth(arn: string): Promise<readonly (string | null)[]>;
}

export interface ListenerPolicyApi extends ListenerPolicyReader {
  modifyListenerPolicy(arn: string, policy: string): Promise<string | null>;
}

const CONTROLLER =
  /^(?:aws:cloudformation:|eks:eks-cluster-name$|elbv2\.k8s\.aws\/|ingress\.k8s\.aws\/|service\.k8s\.aws\/|kubernetes\.io\/|aws:eks:|terraform|pulumi|aws:elasticbeanstalk:)/i;

async function identity(client: ListenerPolicyReader, arn: string) {
  const listener = await client.describeListener(arn);
  const kind = listenerKind(arn);
  const balance = arn.replace(":listener/", ":loadbalancer/").replace(/\/[^/]+$/, "");
  return kind !== undefined &&
    listener?.arn === arn &&
    listener.balance === balance &&
    listener.protocol === (kind === "application" ? "HTTPS" : "TLS")
    ? listener
    : null;
}

async function unmanaged(client: ListenerPolicyReader, arn: string, balance: string): Promise<boolean> {
  if (/^wardensec(?:-|$)/i.test(LISTENER_ARN.exec(arn)?.[2] ?? "")) return false;
  const tags = await client.describeTags([arn, balance]);
  const listener = tags.find((row) => row.arn === arn);
  return (
    tags.length === 2 &&
    listener !== undefined &&
    tags.some((row) => row.arn === balance) &&
    listener.tags.filter((tag) => tag.key === UNMANAGED_LISTENER_TAG).length === 1 &&
    listener.tags.some((tag) => tag.key === UNMANAGED_LISTENER_TAG && tag.value === "unmanaged") &&
    tags.every((row) => row.tags.every((tag) => !CONTROLLER.test(tag.key)))
  );
}

async function backendReady(client: ListenerPolicyReader, balance: string, protocol: string): Promise<boolean> {
  const prefix = `${balance.split(":loadbalancer/")[0]}:targetgroup/`;
  const arns = new Set<string>();
  let marker: string | null = null;
  // A TLS listener can change backend policy precedence for the entire load balancer. Refuse any encrypted backend.
  for (let page = 0; page < 4; page++) {
    const read = await client.describeTargetGroups(balance, marker);
    for (const group of read.items) {
      if (!group.arn.startsWith(prefix) || arns.has(group.arn) || group.protocol !== protocol) return false;
      arns.add(group.arn);
    }
    if (arns.size > 16) return false;
    if (read.next === null) {
      if (arns.size === 0) return false;
      const health = await Promise.all([...arns].map((arn) => client.describeTargetHealth(arn)));
      return health.every((states) => states.length > 0 && states.every((state) => state === "healthy"));
    }
    if (read.next === marker) return false;
    marker = read.next;
  }
  return false;
}

type ListenerRefusal = Extract<RefusalCode, `listener_${string}`> | "gone";
type Admission = { readonly ok: true; readonly policy: string } | { readonly ok: false; readonly why: ListenerRefusal };

export async function checkListenerPolicy(client: ListenerPolicyReader, target: Obj): Promise<Admission> {
  const config = listenerConfig(target);
  if (config === null) return { ok: false, why: "gone" };
  const { arn, before, after, clients } = config;
  const current = await identity(client, arn);
  if (current === null) return { ok: false, why: "gone" };
  if (current.policy !== before) return { ok: false, why: "listener_policy_changed" };
  if (!(await unmanaged(client, arn, current.balance))) return { ok: false, why: "listener_ownership_unproven" };
  const kind = listenerKind(arn) as "application" | "network";
  const [oldPolicy, newPolicy] = await Promise.all([client.describeSslPolicy(before), client.describeSslPolicy(after)]);
  if (
    (current.mtls !== null && current.mtls !== "off") ||
    [oldPolicy, newPolicy].some(
      (policy) =>
        !policy?.kinds.includes(kind) ||
        clients.some((profile) => {
          const [protocol, cipher] = profile.split("/") as [string, string];
          return (
            !policy.protocols.includes(protocol) ||
            !policy.ciphers.includes(cipher) ||
            (protocol === "TLSv1.3") !== cipher.startsWith("TLS_")
          );
        }),
    )
  )
    return { ok: false, why: "listener_client_incompatible" };
  if (!(await backendReady(client, current.balance, kind === "application" ? "HTTP" : "TCP"))) {
    return { ok: false, why: "listener_backend_unproven" };
  }
  return { ok: true, policy: before };
}

interface Ports extends Clock {
  readonly reader: ListenerPolicyReader;
  readonly target: Obj;
  readonly writer: (call: Obj) => Pick<ListenerPolicyApi, "modifyListenerPolicy">;
}

export function listenerPolicyHand(ports: Ports): Hand {
  const client = ports.reader;
  const target = listenerConfig(ports.target);
  function checked(call: Obj) {
    const config = target;
    const params = call.params as Obj | undefined;
    const undo = call.op === "restore_listener_policy";
    if (
      !config ||
      call.resource_arn !== config.arn ||
      (call.op !== "set_listener_policy" && !undo) ||
      params === undefined ||
      params === null ||
      Object.keys(params).length !== 2 ||
      params.Before !== (undo ? config.after : config.before) ||
      params.SslPolicy !== (undo ? config.before : config.after)
    )
      throw new Answer("InvalidListenerPolicyBinding");
    return { ...config, undo, from: params.Before as string, to: params.SslPolicy as string };
  }
  const live = async (arn: string) => {
    const value = await identity(client, arn);
    if (!value || !SSL_POLICY.test(value.policy ?? "")) throw new Answer("ListenerPolicyUnread");
    return value;
  };
  return {
    async prior(_h, draft) {
      if (draft.op !== "set_listener_policy") return undefined;
      const p = checked(draft as unknown as Obj);
      return { SslPolicy: (await live(p.arn)).policy };
    },
    async call(_h, call) {
      try {
        const p = checked(call);
        if (!p.undo && (call.recorded_prior as Obj | undefined)?.SslPolicy !== p.from) {
          return { outcome: "ListenerPolicyChanged" };
        }
        if (!p.undo) {
          const check = await checkListenerPolicy(client, ports.target);
          if (!check.ok)
            return { outcome: check.why === "gone" ? "ListenerPolicyUnread" : check.why.replaceAll("_", ".") };
        } else {
          const current = await live(p.arn);
          if (!(await unmanaged(client, p.arn, current.balance))) return { outcome: "ListenerOwnershipUnproven" };
        }
        // The provider has no compare-and-swap. Keep this read directly at the write boundary.
        const current = await live(p.arn);
        if (p.undo && current.policy === p.to) return { outcome: "already" };
        if (current.policy !== p.from) return { outcome: "ListenerPolicyChanged" };
        const requestId = await ports.writer(call).modifyListenerPolicy(p.arn, p.to);
        if (p.undo && !(await readBackLoop(ports, [call], async () => (await live(p.arn)).policy === p.to))) {
          throw new Error("Listener undo readback pending");
        }
        return requestId === null ? { outcome: "ok" } : { outcome: "ok", aws_request_id: requestId };
      } catch (e) {
        return answerOf(e, false, () => false);
      }
    },
    async observe(_h, call) {
      const p = checked(call);
      const policy = (await live(p.arn)).policy;
      if (policy === p.to) return "effect";
      if (policy === p.from) return "none";
      throw new Answer("ListenerPolicyChanged");
    },
    inverse(_h, forward): CallDraft {
      const p = checked(forward);
      const prior = (forward.recorded_prior as Obj | undefined)?.SslPolicy;
      if (p.undo) throw new Answer("InvalidListenerPolicyBinding");
      return {
        item: Number(forward.item),
        step: Number(forward.step),
        op: "restore_listener_policy",
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: p.arn,
        params: { Before: p.to, SslPolicy: prior === p.from ? prior : null },
      };
    },
    readBack(_h, forward) {
      return readBackLoop(ports, forward, async (call) => {
        const p = checked(call);
        const state = await live(p.arn);
        if (state.policy !== p.to) return false;
        if (!p.undo && !(await backendReady(client, state.balance, state.protocol === "HTTPS" ? "HTTP" : "TCP"))) {
          return false;
        }
        // Re-read the same frontend key after backend verification. A read failure never clears it.
        const current = await live(p.arn);
        return listenerFindingKey(current.arn) === listenerFindingKey(p.arn) && current.policy === p.to;
      });
    },
  };
}
