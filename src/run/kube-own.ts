import { LEASE_NAME } from "../lane/lease.js";
import { EXTERNAL_SECRETS_CONTROLLER } from "../model/config.js";
import type { KeyedHash } from "../model/primitives.js";
import { SELF_NAMESPACE } from "../normalise/eks-audit.js";
import type { KubeWorkKeyed } from "../rules/types.js";

export { EXTERNAL_SECRETS_CONTROLLER };

// The writes a healthy install makes in its own namespace in normal running, each as one work: the identity proven for
// it and the objects the release's chart declares for it (charts/wardensec/templates; src/run/kube-own.test.ts holds
// every name to the chart). V-029 shows a write as the install's own only when both match; the same identity on
// another object, and another identity on these objects, are judged as any other write.

/** The load balancer controller the chart's admission guard names (admission-guard.yaml, variable lbController). */
export const LOAD_BALANCER_CONTROLLER = "system:serviceaccount:kube-system:aws-load-balancer-controller";

/** The chart's ServiceAccounts its pods run as (serviceaccounts.yaml; the guard pins each pod to one of them). */
export const POD_ACCOUNTS: readonly string[] = ["wardensec", "wardensec-console", "wardensec-egress"];
/** The account the lane's pod runs as, which renews the lane's Lease (rbac.yaml, Role scanner-runs). */
export const LANE_ACCOUNT = `system:serviceaccount:${SELF_NAMESPACE}:wardensec`;

/** The ExternalSecrets the chart declares, each writing the Secret of the same name (externalsecret.yaml). */
export const EXTERNAL_SECRETS: readonly string[] = ["wardensec-secrets", "wardensec-embers", "wardensec-push-staged"];
/** The chart's SecretStore and the account it mints tokens for (secretstore.yaml). */
export const SECRET_STORE = "wardensec-sm";
export const SECRET_STORE_ACCOUNT = "wardensec-secrets-reader";
/** The console's TargetGroupBinding (targetgroupbinding.yaml). */
export const TARGET_GROUP_BINDING = "wardensec-console";

type Writer = { readonly identity: "service_account"; readonly username: string } | { readonly identity: "node" };

export interface KubeWork {
  readonly writer: Writer;
  readonly api_group: string;
  readonly resource: string;
  // "" for the object itself.
  readonly subresource: string;
  readonly verbs: readonly string[];
  // null: any name, for Events alone, whose names the API server generates.
  readonly names: readonly string[] | null;
}

const WRITE = ["create", "update", "patch"] as const;
const STATUS = ["update", "patch"] as const;

// A controller's Events on the objects it reconciles, in either API group.
function events(writer: Writer): KubeWork[] {
  return ["", "events.k8s.io"].map((api_group) => ({
    writer,
    api_group,
    resource: "events",
    subresource: "",
    verbs: WRITE,
    names: null,
  }));
}

/** Every work of the install's own in its namespace, with the External Secrets controller the install signed. */
export function installKubeWorks(o: { readonly external_secrets: string }): KubeWork[] {
  const lane: Writer = { identity: "service_account", username: LANE_ACCOUNT };
  const node: Writer = { identity: "node" };
  const eso: Writer = { identity: "service_account", username: o.external_secrets };
  const lbc: Writer = { identity: "service_account", username: LOAD_BALANCER_CONTROLLER };
  return [
    // The lane holds and renews its one Lease (src/lane/lease.ts).
    {
      writer: lane,
      api_group: "coordination.k8s.io",
      resource: "leases",
      subresource: "",
      verbs: ["create", "update"],
      names: [LEASE_NAME],
    },
    // A kubelet mints its pods' projected tokens; the Node authorizer confines it to accounts of pods bound to it.
    {
      writer: node,
      api_group: "",
      resource: "serviceaccounts",
      subresource: "token",
      verbs: ["create"],
      names: POD_ACCOUNTS,
    },
    // The External Secrets controller: the reader's token for each store client, each ExternalSecret's status, the
    // Secret it names, the store's status, and its Events. Never a delete.
    {
      writer: eso,
      api_group: "",
      resource: "serviceaccounts",
      subresource: "token",
      verbs: ["create"],
      names: [SECRET_STORE_ACCOUNT],
    },
    {
      writer: eso,
      api_group: "external-secrets.io",
      resource: "externalsecrets",
      subresource: "status",
      verbs: STATUS,
      names: EXTERNAL_SECRETS,
    },
    { writer: eso, api_group: "", resource: "secrets", subresource: "", verbs: WRITE, names: EXTERNAL_SECRETS },
    {
      writer: eso,
      api_group: "external-secrets.io",
      resource: "secretstores",
      subresource: "status",
      verbs: STATUS,
      names: [SECRET_STORE],
    },
    ...events(eso),
    // The load balancer controller: the binding's finalizer (the guard admits it a metadata change only), its status,
    // and its Events.
    {
      writer: lbc,
      api_group: "elbv2.k8s.aws",
      resource: "targetgroupbindings",
      subresource: "",
      verbs: STATUS,
      names: [TARGET_GROUP_BINDING],
    },
    {
      writer: lbc,
      api_group: "elbv2.k8s.aws",
      resource: "targetgroupbindings",
      subresource: "status",
      verbs: STATUS,
      names: [TARGET_GROUP_BINDING],
    },
    ...events(lbc),
  ];
}

/** The works keyed as the boundary keys an audited username and an object's name. */
export function keyedKubeWorks(works: readonly KubeWork[], keyed: (value: string) => KeyedHash): KubeWorkKeyed[] {
  return works.map((w) => ({
    identity: w.writer.identity,
    ...(w.writer.identity === "service_account" ? { writer_h: keyed(w.writer.username) } : {}),
    api_group: w.api_group,
    resource: w.resource,
    subresource: w.subresource,
    verbs: [...w.verbs],
    ...(w.names === null ? {} : { names_h: w.names.map((n) => keyed(n)) }),
  }));
}
