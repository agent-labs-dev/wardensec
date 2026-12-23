import { z } from "zod";
import { edgeArnParts } from "../../model/config.js";
import { type ApiName, sha256Hex, type Token, tokenOr } from "../../model/index.js";
import type { KindSpec } from "./collect.js";
import { K8sObject } from "./meta.js";
import type { EdgeBindingPins, ListStats } from "./types.js";

// elbv2.k8s.aws TargetGroupBindings: the one in-cluster path that registers pods into the console's or the signer's
// target group.

export const TGB_GROUP = "elbv2.k8s.aws";
export const TGB_API: ApiName = "k8s:elbv2.k8s.aws/v1beta1/targetgroupbindings";
export const TGB_PATH = "/apis/elbv2.k8s.aws/v1beta1/targetgroupbindings";

// one binding per target group, named for its Service and binding that Service's port 8080 by IP.
export const EDGE_BINDING_NAMES = { console: "wardensec-console", signer: "wardensec-signer" } as const;
export const EDGE_BINDING_PORT = 8080;
export type EdgeTarget = keyof typeof EDGE_BINDING_NAMES;

const TargetGroupBinding = K8sObject.extend({
  spec: z
    .looseObject({
      targetGroupARN: z.string().optional(),
      // Newer controllers bind by name as well as by ARN; either one reaches the target group.
      targetGroupName: z.string().optional(),
      serviceRef: z
        .looseObject({ name: z.string().optional(), port: z.union([z.number(), z.string()]).optional() })
        .optional(),
      networking: z.unknown().optional(),
    })
    .optional(),
});
type TargetGroupBinding = z.infer<typeof TargetGroupBinding>;

export interface BindingDefect {
  // As the apiserver served them: untrusted text, reaching a finding only through edgeBindingSubject.
  namespace: string;
  name: string;
  target: EdgeTarget;
  matched_by: "arn" | "name";
  namespace_pinned: boolean;
  name_pinned: boolean;
  service_pinned: boolean;
  networking_block: boolean;
}

// complete: every binding was listed, or the group is not served and nothing can bind.
export type EdgeReadStatus = "complete" | "partial" | "unobserved";

export interface TargetGroupBindingView {
  status: EdgeReadStatus;
  // The receipt reason the list stopped on; absent when complete.
  reason?: Token;
  // Bindings naming a Warden target group, pinned or not.
  bound: number;
  defects: BindingDefect[];
}

function matchTarget(
  tgb: TargetGroupBinding,
  pins: EdgeBindingPins,
): { target: EdgeTarget; matched_by: "arn" | "name" } | null {
  const arns: [EdgeTarget, string | null][] = [
    ["console", pins.console_arn],
    ["signer", pins.signer_arn],
  ];
  for (const [target, arn] of arns) {
    if (arn !== null && tgb.spec?.targetGroupARN === arn) return { target, matched_by: "arn" };
  }
  for (const [target, arn] of arns) {
    const name = arn === null ? undefined : edgeArnParts(arn)?.name;
    if (name !== undefined && tgb.spec?.targetGroupName === name) return { target, matched_by: "name" };
  }
  return null;
}

// Why a list stopped short, as the receipt names it; undefined when it drained cleanly.
function listReason(stats: ListStats): Token | undefined {
  switch (stats.capped) {
    case "AccessDenied":
    case "Timeout":
    case "ByteBudget":
    case "PaginationIncomplete":
      return stats.capped;
    case "NotFound":
    case "ApiError":
      return "ReadFailed";
    case undefined:
      break;
  }
  if (!stats.exhausted) return "PaginationIncomplete";
  return stats.malformed > 0 ? "SchemaRejected" : undefined;
}

export class BindingObserver {
  bound = 0;
  readonly defects: BindingDefect[] = [];

  constructor(readonly pins: EdgeBindingPins) {}

  spec(): KindSpec<TargetGroupBinding> {
    return {
      kind: "k8s.service",
      api: TGB_API,
      path: TGB_PATH,
      schema: TargetGroupBinding,
      reduce: (tgb) => {
        this.observe(tgb);
        return undefined;
      },
    };
  }

  observe(tgb: TargetGroupBinding): void {
    const match = matchTarget(tgb, this.pins);
    if (match === null) return;
    this.bound += 1;
    const expected = EDGE_BINDING_NAMES[match.target];
    const ref = tgb.spec?.serviceRef;
    const networking = tgb.spec?.networking;
    const d: BindingDefect = {
      namespace: tgb.metadata.namespace ?? "",
      name: tgb.metadata.name,
      ...match,
      namespace_pinned: tgb.metadata.namespace === this.pins.namespace,
      name_pinned: tgb.metadata.name === expected,
      service_pinned: ref?.name === expected && ref.port === EDGE_BINDING_PORT,
      // Any networking block, empty included, asks the controller to write security group rules the edge stack owns.
      networking_block: networking !== undefined && networking !== null,
    };
    if (d.namespace_pinned && d.name_pinned && d.service_pinned && !d.networking_block) return;
    this.defects.push(d);
  }

  // `served` is discovery's answer for elbv2.k8s.aws: false when the cluster does not serve the group, so no binding
  // can exist and nothing was listed; undefined when discovery did not answer.
  view(stats: ListStats | undefined, served: boolean | undefined): TargetGroupBindingView {
    const defects = [...this.defects].sort((a, b) =>
      a.namespace === b.namespace ? (a.name < b.name ? -1 : 1) : a.namespace < b.namespace ? -1 : 1,
    );
    if (served === false) return { status: "complete", bound: 0, defects: [] };
    if (stats === undefined) return { status: "unobserved", reason: "ReadFailed", bound: this.bound, defects };
    const reason = listReason(stats);
    if (reason === undefined) return { status: "complete", bound: this.bound, defects };
    return { status: stats.pages === 0 ? "unobserved" : "partial", reason, bound: this.bound, defects };
  }
}

// A binding's namespace/name as a finding subject. Kubernetes names fit a Token; anything longer is named by a digest.
export function edgeBindingSubject(d: Pick<BindingDefect, "namespace" | "name">): Token {
  const id = `${d.namespace}/${d.name}`;
  return tokenOr(id, `tgb-${sha256Hex(id).slice(0, 16)}`);
}
