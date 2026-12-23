import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseAllDocuments } from "yaml";

// What the manifest gates share: the repository root, the shape of a Kubernetes object, and the checks the chart's
// gates hold its objects to.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

export type K8sDoc = {
  apiVersion?: string;
  kind?: string;
  metadata?: {
    name?: string;
    namespace?: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
    finalizers?: string[];
  };
  [k: string]: unknown;
};

type Obj = Record<string, unknown>;

export function parseDocs(text: string): K8sDoc[] {
  return parseAllDocuments(text)
    .map((d) => d.toJS() as K8sDoc | null)
    .filter((d): d is K8sDoc => d !== null && typeof d === "object");
}

export function loadDocs(file: string): K8sDoc[] {
  return parseDocs(readFileSync(file, "utf8"));
}

// config.yaml `scan` names the run profile and nothing else: the cadence, the anchor, the manual-run limits and the
// pause are the signed scan.* rows the tick gate reads from the ledger, and the interval's bounds are the
// scan.interval_seconds row's.
export function checkScanCadence(scan: Obj, label: string): string[] {
  const out: string[] = [];
  for (const k of Object.keys(scan)) {
    if (k !== "profile") out.push(`${label}: config.yaml scan.${k} is a setting signed in the console, not wiring`);
  }
  if (scan.profile !== undefined && scan.profile !== "full" && scan.profile !== "log") {
    out.push(`${label}: config.yaml scan.profile must be full or log`);
  }
  return out;
}

// The ServiceAccounts the administrator maps to a role by Pod Identity (wardensec-base-sign-in.yaml ScannerPodIdentity
// and ConsolePodIdentity), each to the hub role of its fixed name.
export const POD_IDENTITY_ACCOUNTS: Readonly<Record<string, string>> = {
  wardensec: "Wardensec-Hub-ReadOnly",
  "wardensec-console": "Wardensec-Console",
};
const IRSA_ROLE_ANNOTATION = "eks.amazonaws.com/role-arn";

export function podIdentityIssues(dir: string, docs: readonly K8sDoc[]): string[] {
  const out: string[] = [];
  for (const [account, role] of Object.entries(POD_IDENTITY_ACCOUNTS)) {
    const sa = docs.find(
      (d) => d.kind === "ServiceAccount" && d.metadata?.name === account && d.metadata?.namespace === "wardensec",
    );
    if (sa === undefined) {
      out.push(
        `${dir}: ServiceAccount wardensec/${account} is missing: the administrator's Pod Identity association to ${role} names it`,
      );
      continue;
    }
    if (sa.metadata?.annotations?.[IRSA_ROLE_ANNOTATION] !== undefined)
      out.push(
        `${dir}: ServiceAccount wardensec/${account} takes its AWS identity from the administrator's Pod Identity association to ${role}; an ${IRSA_ROLE_ANNOTATION} annotation would be a second identity`,
      );
  }
  return out;
}
