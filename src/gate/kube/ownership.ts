import { createHash } from "node:crypto";
import { appliedKey, type KubePlan } from "../../install/kube/chart-records.js";
import { type KubeClient, type KubeObject, type KubeRef, refOf } from "../../install/kube/client.js";
import { KUBE_UID } from "../../install/kube/identity.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import {
  type CreationFields,
  creationFieldDifference,
  creationFieldsDigest,
  isCreationFields,
  matchesCreationFields,
  ownershipMigration,
} from "./ownership-fields.js";
import { type OwnershipLog, type OwnershipOutcome, ownershipObjectName } from "./ownership-notice.js";
import { matchesDeclaredFields } from "./plan.js";

export type KubeBirth = {
  readonly kind: string;
  readonly namespace: string | null;
  readonly name: string;
  readonly uid: string;
  readonly version: string;
  readonly fields: CreationFields;
};

const metadata = (object: KubeObject) => (record(object.metadata) ? object.metadata : {});
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const version = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9._:/=-]{1,128}$/.test(value);
const named = (value: unknown): value is string =>
  typeof value === "string" && /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/.test(value);

export const birthKey = (planSha: string) =>
  appliedKey(createHash("sha256").update("kubernetes-create\0").update(planSha).digest("hex"));
const kindName = (ref: Pick<KubeBirth, "kind" | "namespace" | "name">) =>
  `${ref.kind}/${ref.namespace ?? ""}/${ref.name}`;
export const renderedObjectSha256 = (obj: KubeObject): string =>
  createHash("sha256")
    .update(canonicalJson(JSON.parse(JSON.stringify(obj)) as Json))
    .digest("hex");

export function birthOf(ref: KubeRef, object: KubeObject, fields: CreationFields): KubeBirth | null {
  const { uid, resourceVersion } = metadata(object);
  return typeof uid === "string" &&
    KUBE_UID.test(uid) &&
    version(resourceVersion) &&
    matchesCreationFields(object, fields) &&
    creationFieldDifference(object, fields) === null
    ? { kind: ref.kind, namespace: ref.namespace, name: ref.name, uid, version: resourceVersion, fields }
    : null;
}

export function isBirths(value: unknown): value is KubeBirth[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= 512 &&
    value.every(
      (row) =>
        record(row) &&
        Object.keys(row).length === 6 &&
        typeof row.kind === "string" &&
        /^[A-Z][A-Za-z]{0,63}$/.test(row.kind) &&
        (row.namespace === null || named(row.namespace)) &&
        named(row.name) &&
        typeof row.uid === "string" &&
        KUBE_UID.test(row.uid) &&
        version(row.version) &&
        isCreationFields(row.fields),
    ) &&
    new Set(value.map(kindName)).size === value.length
  );
}

export async function ownCreatedObjects(
  client: Pick<KubeClient, "get" | "handoff">,
  plan: KubePlan,
  rendered: readonly KubeObject[],
  births: readonly KubeBirth[],
  log: OwnershipLog,
): Promise<string | null> {
  const creates = new Map(
    plan.objects.filter((row) => row.action === "create" || row.action === "adopt").map((row) => [kindName(row), row]),
  );
  const objects = new Map(rendered.map((object) => [kindName(refOf(object)), object]));
  const refuse = (birth: KubeBirth, attempt: number, outcome: OwnershipOutcome, detail: string) => {
    log({ object: birth, attempt, outcome });
    const uid =
      outcome === "handoff_uid_changed" || outcome === "handoff_object_missing" ? "" : ` (recorded UID ${birth.uid})`;
    return `${ownershipObjectName(birth)}${uid} ${detail} Run warden setup go again.`;
  };
  for (const birth of births) {
    const id = kindName(birth);
    const approved = creates.get(id);
    const object = objects.get(id);
    if (
      approved === undefined ||
      object === undefined ||
      (approved.action === "adopt" &&
        (approved.live_uid !== birth.uid || approved.creation_fields_sha256 === undefined)) ||
      renderedObjectSha256(object) !== approved.rendered_sha256 ||
      (approved.creation_fields_sha256 !== undefined &&
        creationFieldsDigest(birth.fields) !== approved.creation_fields_sha256)
    )
      return refuse(birth, 0, "handoff_unapproved", "is not an approved creation.");
  }
  for (const birth of births) {
    const declared = objects.get(kindName(birth)) as KubeObject;
    const ref = refOf(declared);
    const attempts = 3;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      let live: Awaited<ReturnType<KubeClient["get"]>>;
      try {
        live = await client.get(ref);
      } catch {
        return refuse(birth, attempt, "handoff_read_unavailable", "could not be read.");
      }
      if (live === null)
        return refuse(birth, attempt, "handoff_object_missing", `was not found. Expected UID ${birth.uid}.`);
      const { uid, resourceVersion } = metadata(live);
      if (uid !== birth.uid) {
        const observed = typeof uid === "string" && KUBE_UID.test(uid) ? uid : "unreadable";
        return refuse(
          birth,
          attempt,
          "handoff_uid_changed",
          `has observed UID ${observed}. Expected UID ${birth.uid}.`,
        );
      }
      if (!matchesDeclaredFields(ref, declared, live))
        return refuse(birth, attempt, "handoff_fields_changed", "fields differ from the approved create.");
      const changed = creationFieldDifference(live, birth.fields);
      if (changed !== null)
        return refuse(birth, attempt, "handoff_default_changed", `field ${changed} differs from the recorded create.`);
      if (!version(resourceVersion))
        return refuse(birth, attempt, "handoff_version_unreadable", "resource version could not be read.");
      const migration = ownershipMigration(live, birth.fields);
      if (migration === null)
        return refuse(birth, attempt, "handoff_owners_changed", "ownership differs from the recorded create.");
      if (migration === "held") {
        log({ object: ref, attempt, outcome: "already_held" });
        break;
      }
      let result: Awaited<ReturnType<KubeClient["handoff"]>>;
      try {
        result = await client.handoff(ref, birth.uid, resourceVersion, migration);
      } catch {
        return refuse(birth, attempt, "handoff_write_unconfirmed", "ownership could not be confirmed.");
      }
      if (result === "owned") {
        log({ object: ref, attempt, outcome: "finished" });
        break;
      }
      if (result === "refused")
        return refuse(birth, attempt, "handoff_write_refused", "ownership could not be recorded.");
      if (attempt === attempts)
        return refuse(
          birth,
          attempt,
          "handoff_conflicts_exhausted",
          "kept changing before ownership could be recorded.",
        );
    }
  }
  return null;
}
