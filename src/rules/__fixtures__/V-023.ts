import type { z } from "zod";
import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-023.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

// V-023 scenario builders and the fixtures/rules/V-023/* files they generate (tools/gen-rule-fixtures.ts). Records are
// shaped as the normaliser leaves them: a repository's ARN keyed, its policy the trusted statement structure (principal
// accounts plain, principals keyed), a container's registry host keyed beside its image hash. Nothing here names a
// real estate.
export const RULE_ID = "V-023";
export const OUTSIDE = "999999999999";
const h = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);
export const registryH = (host: string): KeyedHash => h(`registry|${host}`);
export const ALLOWED_HOST = "registry.example.test";
export const ORG_ECR = `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com`;

type Stmt = Record<string, JsonValue>;
export const pullTo = (principal: Record<string, JsonValue>, condition?: JsonValue[]): Stmt => ({
  Effect: "Allow",
  Action: ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
  Principal: principal,
  ...(condition === undefined ? {} : { Condition: condition }),
});
export const account = (id: string): Record<string, JsonValue> => ({
  AWS: [{ h: h(`arn:aws:iam::${id}:root`), account: id, kind: "root" }],
});
export const ANYONE: Record<string, JsonValue> = { Any: true };

export interface RepoOpts {
  mutability?: "MUTABLE" | "IMMUTABLE" | "MUTABLE_WITH_EXCLUSION";
  // undefined: the policy was not read (no PolicyRead); [] with absent: AWS said there is none.
  statements?: Stmt[];
  absent?: boolean;
}

export function repositoryRecord(name: string, o: RepoOpts = {}): EvidenceRecord {
  const arn = `arn:aws:ecr:${REGION}:${ACCOUNT}:repository/${name}`;
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    RegistryId: ACCOUNT,
    ImageTagMutability: o.mutability ?? "IMMUTABLE",
    ScanOnPush: true,
  };
  if (o.absent === true) material.PolicyRead = "absent";
  else if (o.statements !== undefined) {
    material.PolicyRead = "present";
    material.Policy = { Version: "2012-10-17", Statement: o.statements };
  }
  return {
    eid: eidFor("ecr.repository", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "ecr.repository",
    source: {
      api: "ecr:DescribeRepositories",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: { maxResults: 1000 },
    },
    resource: { type: "AWS::ECR::Repository", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.Name": "STR#2301" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface ImageOpts {
  host: string;
  pinned: boolean;
  // false: a reader from before the image facts (no registry or pin leaf): undecided, never judged.
  facts?: boolean;
}

const ECR_ACCOUNT = /^(\d{12})\.dkr\.ecr\./;

// One controller's pod group as collectors/k8s/pods.ts emits it: material.spec.containers[] with the image facts.
export function podRecord(name: string, images: ImageOpts[], o: { system?: boolean } = {}): EvidenceRecord {
  const stableId = `${CLUSTER}/Pod:ReplicaSet/${o.system === true ? "kube-system" : "apps"}/${name}`;
  const containers = images.map((i, n) => ({
    image_h: h(`image|${name}|${n}`),
    ...(i.facts === false
      ? {}
      : {
          image_registry_h: registryH(i.host),
          image_ecr_account: ECR_ACCOUNT.exec(i.host)?.[1] ?? null,
          image_pinned: i.pinned,
        }),
    env: [],
    privileged: false,
  }));
  const material: Record<string, JsonValue> = {
    controller_kind: "ReplicaSet",
    system_namespace: o.system === true,
    spec: { containers },
    running_digest_ids: [],
    running_digests_truncated: false,
  };
  return {
    eid: eidFor("k8s.pod", ACCOUNT, REGION2, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind: "k8s.pod",
    source: {
      api: "k8s:core/v1/pods",
      account: ACCOUNT,
      region: REGION2,
      cluster: CLUSTER,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { limit: 500 },
    },
    resource: { type: "v1/Pod", stable_id_h: h(stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { pod_count: 2, running_digests: [] },
    untrusted: { "material.controller_name": "STR#2302" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function v023Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: [...healthyReceipts(), receipt("ecr")], ...over });
}

export function repositoryEstate(): EvidenceRecord[] {
  return [
    repositoryRecord("open-to-all", { statements: [pullTo(ANYONE)] }),
    repositoryRecord("shared-out", { statements: [pullTo(account(OUTSIDE))], mutability: "MUTABLE" }),
    repositoryRecord("exclusions", { absent: true, mutability: "MUTABLE_WITH_EXCLUSION" }),
  ];
}

export function imageEstate(): EvidenceRecord[] {
  return [
    podRecord("api", [
      { host: "docker.io", pinned: false },
      { host: ORG_ECR, pinned: true },
    ]),
    podRecord("worker", [{ host: ORG_ECR, pinned: false }]),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V023_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-023/pos/repository-policies-and-mutable-tags.json",
    fixture: {
      name: "a repository anyone can pull, one shared with an outside account and two with overwritable tags",
      rule_id: RULE_ID,
      kind: "positive",
      input: v023Input(repositoryEstate()),
      expect: {
        findings: 4,
        severities: { "check=repo_public": "high", "check=repo_external": "high", "check=tag_mutable": "low" },
        titles: [TITLES.REPO_PUBLIC, TITLES.REPO_EXTERNAL, TITLES.TAG_MUTABLE],
        facts: [
          { check: "repo_public", anyone: true },
          { check: "repo_external", external_accounts: 1, undecided_accounts: 0 },
          { check: "tag_mutable", tag_mutability: "MUTABLE", with_exclusions: false },
          { check: "tag_mutable", tag_mutability: "MUTABLE_WITH_EXCLUSION", with_exclusions: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-023/pos/images-off-list-and-unpinned.json",
    fixture: {
      name: "with the list empty, a Docker Hub image is off the organization's ECR, and two images run by tag",
      rule_id: RULE_ID,
      kind: "positive",
      input: v023Input(imageEstate()),
      expect: {
        findings: 3,
        severities: { "check=image_off_allowlist": "medium", "check=image_unpinned": "low" },
        titles: [TITLES.IMAGE_OFF_ALLOWLIST, TITLES.IMAGE_UNPINNED],
        facts: [
          { check: "image_off_allowlist", off_allowlist: 1, containers: 2, allowlist: "org_ecr" },
          { check: "image_unpinned", unpinned: 1, containers: 2 },
          { check: "image_unpinned", unpinned: 1, containers: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-023/neg/org-only-pinned-and-system.json",
    fixture: {
      name: "an organization-pinned grant, an in-organization account, immutable tags, pinned images and kube-system",
      rule_id: RULE_ID,
      kind: "negative",
      input: v023Input([
        repositoryRecord("org-fenced", {
          statements: [
            pullTo(ANYONE, [{ op: "StringEquals", key: "aws:PrincipalOrgID", values: [h("o-example")] }]),
            pullTo(account(ACCOUNT)),
          ],
        }),
        repositoryRecord("denied-to-all", {
          statements: [pullTo(ANYONE), { ...pullTo(ANYONE), Effect: "Deny" }],
        }),
        repositoryRecord("unread"),
        podRecord("pinned", [{ host: ORG_ECR, pinned: true }]),
        podRecord("coredns", [{ host: "docker.io", pinned: false }], { system: true }),
        podRecord("old-reader", [{ host: "docker.io", pinned: false, facts: false }]),
      ]),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-023/empty/ecr-and-k8s-receipts-failed.json",
    fixture: {
      name: "ecr and k8s FAILED: the rule is UNOBSERVED, never clean, even with an open repository in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...repositoryEstate(), ...imageEstate()],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "k8s"),
          receipt("ecr", { status: "FAILED", reason: "AccessDenied" }),
          receipt("k8s", { status: "FAILED", reason: "AccessDenied", cluster: CLUSTER }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
