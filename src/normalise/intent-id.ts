import { INTENT_ID_NAME, INTENT_ID_SESSION } from "../model/intent-id.js";

function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

const NAME_FIELDS = [
  "userName",
  "roleName",
  "roleArn",
  "policyName",
  "policyArn",
  "bucketName",
  "bucket",
  "groupName",
  "groupId",
  "aliasName",
  "exportTaskIdentifier",
  "functionName",
  "instanceProfileName",
  "secretId",
  "name",
];
const MARKER =
  /(?:^|[^a-z0-9])(?:(?:artex|pentest|probe|canary)[-_.](?:[a-z][a-z0-9]*[-_.]){0,3}i|exp\d+-worker-i|tasks\/[a-z0-9_.-]+\/i)(\d{1,15})(?![a-z0-9])|(?:^|[^a-z0-9])i(\d{1,15})(?:[-_.])?(?:probe|canary)(?![a-z0-9])/i;
const TEXT_CHARS = 512;
const WALK_NODES = 256;
const WALK_DEPTH = 6;
const WALK_ITEMS = 50;

function marker(value: unknown): number | undefined {
  if (typeof value !== "string" || value.length > TEXT_CHARS) return undefined;
  const match = MARKER.exec(value);
  return match === null ? undefined : Number(match[1] ?? match[2]);
}

const textField = (key: string): boolean => {
  const k = key.toLowerCase();
  return k.endsWith("description") || k === "comment";
};

/**
 * Descriptions, command comments and tags anywhere in the request (a rule's description inside a security-group
 * permission, a key's description, a tag set on a launch). Only the number leaves; the text is never kept.
 */
function textMarker(params: Record<string, unknown>): number | undefined {
  let budget = WALK_NODES;
  const visit = (value: unknown, depth: number, tagged: boolean): number | undefined => {
    if (budget-- <= 0 || depth > WALK_DEPTH || typeof value !== "object" || value === null) return undefined;
    const entries = Array.isArray(value)
      ? value.slice(0, WALK_ITEMS).map((v) => ["", v] as const)
      : Object.entries(value).slice(0, WALK_ITEMS);
    for (const [key, child] of entries) {
      const inTags = tagged || key.toLowerCase().startsWith("tag");
      const id =
        (inTags ? marker(key) : undefined) ??
        (typeof child === "string"
          ? inTags || textField(key)
            ? marker(child.slice(0, TEXT_CHARS))
            : undefined
          : visit(child, depth + 1, inTags));
      if (id !== undefined) return id;
    }
    return undefined;
  };
  return visit(params, 0, false);
}

export function intentIdFacts(raw: Record<string, unknown>): Record<string, number> {
  const params = record(raw.requestParameters);
  const resources = Array.isArray(raw.resources) ? raw.resources.slice(0, 25) : [];
  const names = [
    ...NAME_FIELDS.map((name) => params[name]),
    ...resources.map((value) => {
      const r = record(value);
      return r.ARN ?? r.arn ?? r.ResourceName;
    }),
  ];
  const name = names.map(marker).find((id) => id !== undefined) ?? textMarker(params);
  const identity = record(raw.userIdentity);
  const session =
    identity.type === "AssumedRole" && typeof identity.arn === "string"
      ? /^arn:aws(?:-[a-z0-9-]+)?:sts::\d{12}:assumed-role\/[^/]+\/([^/]+)$/.exec(identity.arn)?.[1]
      : undefined;
  const id = marker(params.roleSessionName) ?? marker(session);
  return {
    ...(name === undefined ? {} : { [INTENT_ID_NAME]: name }),
    ...(id === undefined ? {} : { [INTENT_ID_SESSION]: id }),
  };
}
