import bs58 from "bs58";
import type { AccountId, EvidenceCitation } from "../model/index.js";
import { sha256Bytes } from "../model/index.js";
import type { Tri } from "./eval.js";

// The attack-path graph's nodes and edges. Shared by the AWS edges and the Kubernetes edges; the mechanisms and the
// search read them.

export type NodeId = `n/${string}`;
export type EdgeId = `p/${string}`;

export type NodeKind =
  | "principal"
  | "credential"
  | "resource"
  | "account_admin"
  | "internet"
  | "anyone"
  | "external_account"
  | "k8s_sa"
  | "k8s_group"
  | "k8s_user";

// The most edges one builder records: room in the scanner heap for the other builder and the search index.
export const MAX_BUILDER_EDGES = 250_000;

// The cap a builder runs under. A caller may lower it; a value that is not a count (NaN, negative, infinite) does not.
export function edgeLimit(asked: number | undefined): number {
  return asked !== undefined && Number.isFinite(asked) && asked >= 0
    ? Math.min(MAX_BUILDER_EDGES, Math.floor(asked))
    : MAX_BUILDER_EDGES;
}

export interface GraphNode {
  node: NodeId;
  kind: NodeKind;
  // The immutable id the node is keyed by: a record's keyed stable id (role and user unique ids, KMS key id, bucket
  // name), an account id, or a fixed word for the anyone and internet nodes.
  key: string;
  account?: AccountId;
}

export type EdgeKind =
  | "assume"
  | "pass_role"
  | "pass_role_via_service"
  | "launch_with_role"
  | "update_code"
  | "swap_role"
  | "run_command"
  | "mint_key"
  | "set_login"
  | "attach_policy"
  | "put_policy"
  | "update_trust"
  | "set_default_version"
  | "set_tag"
  | "kms_grant"
  | "pod_identity"
  | "irsa"
  | "node_role"
  | "access_entry"
  | "aws_auth"
  | "k8s_bind"
  | "k8s_admin"
  | "k8s_impersonate"
  | "k8s_pod_as_sa"
  | "k8s_sa_token"
  | "k8s_node_proxy"
  | "k8s_escalate"
  | "read_data"
  | "decrypt"
  | "sign"
  | "reach_port"
  | "public_read"
  | "exploit";

// The mechanism an edge rests on (the MechanismId names of 3.15; owns the closed list and its statuses).
export type EdgeBasis =
  | "identity_policy"
  | "trust_policy"
  | "boundary"
  | "scp"
  | "rcp"
  | "s3_bucket_policy"
  | "s3_acl"
  | "kms_key_policy"
  | "kms_grant"
  | "lambda_policy"
  | "sqs_policy"
  | "sns_policy"
  | "ecr_policy"
  | "backup_vault_policy"
  | "secretsmanager_policy"
  | "k8s_rbac"
  | "eks_access_entry"
  | "aws_auth"
  | "pod_identity"
  | "irsa"
  | "imds";

export interface GraphEdge {
  edge: EdgeId;
  kind: EdgeKind;
  from: NodeId;
  to: NodeId;
  certainty: "proven" | "conditional" | "unknown";
  basis: EdgeBasis;
  // 1..4 records, the source principal's first.
  cites: EvidenceCitation[];
  cost: 1 | 2 | 3 | 4 | 5;
  // An assume edge: what the trust lets the caller do beyond assuming (rule 5).
  session?: { tag_session: Tri; set_source_identity: Tri };
}

// base58(sha256(kind|stable key))[0:10]: stable across runs and renames, since the key is an immutable id.
export function nodeIdOf(kind: NodeKind, key: string): NodeId {
  return `n/${bs58.encode(sha256Bytes(`${kind}|${key}`)).slice(0, 10)}`;
}

export function edgeIdOf(kind: EdgeKind, from: NodeId, to: NodeId, basis: EdgeBasis, discriminator = ""): EdgeId {
  return `p/${bs58.encode(sha256Bytes(`${kind}|${from}|${to}|${basis}|${discriminator}`)).slice(0, 10)}`;
}
