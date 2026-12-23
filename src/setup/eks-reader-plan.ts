import { z } from "zod";
import { EKS_READER_WORDS } from "../console/words/status.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { eksEndpointUrl } from "../install/kube/endpoint.js";
import type { ClusterAccess } from "../install/kube/prerequisites.js";
import { clusterOfArn } from "../install/kube/token.js";
import type { EksReaderProof } from "../model/eks-reader-proof.js";
import { recordedReleaseCommand } from "../release/command.js";
import {
  createVerifiedReader,
  eksReaderGrant,
  type InstallClient,
  type SavedEksReaderEntry,
  supportsReaderAccessEntry,
  verifyExistingReader,
} from "./eks-reader.js";

import { readerAccessCommand, readerAccessReview } from "./eks-reader-receipt.js";

export const WATCH_INSIDE_EKS = "WatchInsideEks";
export const WATCH_INSIDE_EKS_MANUAL = "WatchInsideEksManual";

const ClusterDescription = z.object({
  cluster: z.object({
    arn: z.string(),
    endpoint: z.string().optional(),
    certificateAuthority: z.object({ data: z.string() }).optional(),
    accessConfig: z.object({ authenticationMode: z.string() }).optional(),
    resourcesVpcConfig: z.object({
      endpointPublicAccess: z.boolean(),
      endpointPrivateAccess: z.boolean(),
      publicAccessCidrs: z.array(z.string().regex(/^[0-9a-fA-F.:]+\/[0-9]{1,3}$/)),
    }),
  }),
});

type Description = z.infer<typeof ClusterDescription>["cluster"];

export function readerPrediction(cluster: Description): "public" | "restricted" | "private" | "authentication" {
  if (!supportsReaderAccessEntry(cluster.accessConfig?.authenticationMode ?? null)) return "authentication";
  const config = cluster.resourcesVpcConfig;
  if (!config.endpointPublicAccess) return "private";
  return config.publicAccessCidrs.includes("0.0.0.0/0") ? "public" : "restricted";
}

export interface EksReaderPlanRow {
  readonly arn: string;
  readonly prediction: ReturnType<typeof readerPrediction>;
  readonly publicCidrs: readonly string[];
  readonly publicEndpoint: boolean;
  readonly endpoint?: string;
  readonly manual?: true;
  readonly embeddedOnly: string;
  readonly proof?: EksReaderProof;
  readonly administrator?: {
    readonly manifest: string;
    readonly sha256: string;
    readonly apply: string;
    readonly accessPlan?: string;
  };
}

export async function readEksReaderPlan(input: {
  selected?: string | undefined;
  manual?: string;
  partition: string;
  account: string;
  installId: string | undefined;
  /** The release the plan carries, which the administrator's command is pinned to. */
  release: string | undefined;
  regionalRead: (region: string) => ReadOnlyAws;
  proof?: (grant: SavedEksReaderEntry["grant"], cluster: ClusterAccess) => EksReaderProof | null;
}): Promise<EksReaderPlanRow[]> {
  const listed = (value: string | undefined): string[] =>
    value === undefined ? [] : value.split(",").map((part) => part.trim());
  const manual = new Set(listed(input.manual));
  const arns = [...new Set([...listed(input.selected), ...manual])].sort();
  if (arns.length > 20) throw new Error("Select up to 20 EKS clusters.");
  return await Promise.all(
    arns.map(async (arn) => {
      const target = clusterOfArn(arn);
      if (target.partition !== input.partition || target.account !== input.account) {
        throw new Error("Select EKS clusters in the AWS account where Warden is being installed.");
      }
      const { cluster } = await input
        .regionalRead(target.region)
        .call("eks", "DescribeCluster", { name: target.name }, ClusterDescription);
      if (cluster.arn !== arn) throw new Error("EKS returned a different cluster than the one selected.");
      const grant = input.installId === undefined ? undefined : eksReaderGrant(arn, input.account, input.installId);
      const prediction = readerPrediction(cluster);
      let groupMapping = "";
      if (grant !== undefined && cluster.accessConfig?.authenticationMode === "CONFIG_MAP") {
        groupMapping = `eksctl create iamidentitymapping --cluster ${target.name} --region ${target.region} --arn ${grant.principalArn} --username ${grant.group} --group ${grant.group} --no-duplicate-arns`;
      } else if (grant !== undefined && prediction !== "private" && prediction !== "authentication") {
        groupMapping = `aws eks create-access-entry --region ${target.region} --cluster-name ${target.name} --principal-arn ${grant.principalArn} --type STANDARD --kubernetes-groups ${grant.group} --tags wardensec:install=${grant.installId}`;
      }
      const endpoint = cluster.endpoint === undefined ? undefined : eksEndpointUrl(arn, cluster.endpoint).href;
      const accessPlan =
        grant && endpoint && cluster.certificateAuthority
          ? readerAccessReview(grant, { arn, endpoint, caBase64: cluster.certificateAuthority.data }).planDigest
          : undefined;
      const proof =
        grant && endpoint && cluster.certificateAuthority
          ? input.proof?.(grant, { arn, endpoint, caBase64: cluster.certificateAuthority.data })
          : null;
      return {
        arn,
        prediction,
        ...(proof &&
        proof.accessPlan === accessPlan &&
        proof.arn === arn &&
        proof.endpoint === endpoint &&
        proof.installId === input.installId
          ? { proof }
          : {}),
        ...(manual.has(arn) ? { manual: true as const } : {}),
        publicCidrs: [...cluster.resourcesVpcConfig.publicAccessCidrs].sort(),
        publicEndpoint: cluster.resourcesVpcConfig.endpointPublicAccess,
        ...(cluster.endpoint === undefined ? {} : { endpoint: eksEndpointUrl(arn, cluster.endpoint).href }),
        embeddedOnly: EKS_READER_WORDS.embedded,
        ...(grant === undefined
          ? {}
          : {
              administrator: {
                manifest: grant.manifest,
                sha256: grant.manifestSha256,
                ...(accessPlan === undefined ? {} : { accessPlan }),
                apply: `${accessPlan ? readerAccessCommand(arn, accessPlan, input.release) : "The cluster certificate authority could not be verified."}${groupMapping && accessPlan ? `\nWhen the scanner role exists, map it as cluster administrator:\n${groupMapping}` : ""}`,
              },
            }),
      };
    }),
  );
}

export function eksReaderPlanLines(rows: readonly EksReaderPlanRow[], available = false): string[] {
  if (rows.length === 0) return [];
  const lines: string[] = [
    ...(available ? [] : [EKS_READER_WORDS.unavailable]),
    EKS_READER_WORDS.embedded,
    "Planning read · eks:DescribeCluster",
  ];
  for (const row of rows) {
    const cluster = clusterOfArn(row.arn);
    if (row.prediction === "private") {
      lines.push(
        `${row.arn} — ${EKS_READER_WORDS.aws}. EKS reports a private endpoint. Ask your administrator to connect it to Warden's network.`,
      );
    } else if (row.prediction === "authentication") {
      lines.push(
        `${row.arn} — ${EKS_READER_WORDS.aws}. Access entries are unavailable. Ask your cluster administrator to map the scanner role to the reader group using the cluster's existing authentication mode.`,
      );
    } else {
      lines.push(`Network prediction for ${row.arn} — ${EKS_READER_WORDS[row.prediction]}.`);
      lines.push(
        `Existing resource changed${available ? "" : " when available"} — ${row.arn} gains one administrator-managed reader access entry.`,
      );
      if (row.prediction === "restricted") {
        const cidrs = [...row.publicCidrs, '"$WARDEN_EGRESS_CIDR"'].join(" ");
        lines.push(
          "Set WARDEN_EGRESS_CIDR to the address shown on Install or by `warden footprint`. Check that the current CIDR list still matches before applying.",
          `aws eks update-cluster-config --region ${cluster.region} --name ${cluster.name} --resources-vpc-config publicAccessCidrs=${cidrs.replaceAll(" ", ",")}`,
        );
      }
    }
    if (row.administrator !== undefined) {
      lines.push(
        `Administrator manifest SHA-256 ${row.administrator.sha256} for ${row.arn}.`,
        row.administrator.manifest,
        row.administrator.apply,
      );
    }
  }
  return lines;
}

export async function applyApprovedEksReaderPlan(input: {
  readonly rows: readonly EksReaderPlanRow[];
  readonly account: string;
  readonly installId: string;
  /** The release the approved plan carries, which the administrator's command is pinned to. */
  readonly release: string | undefined;
  readonly client: (row: EksReaderPlanRow) => InstallClient;
  readonly prepare: (grant: SavedEksReaderEntry["grant"]) => Promise<SavedEksReaderEntry | null>;
  readonly keep: (entry: SavedEksReaderEntry) => Promise<void>;
  readonly verifyGrant?: (row: EksReaderPlanRow, grant: SavedEksReaderEntry["grant"]) => Promise<boolean>;
  readonly enroll: (target: { arn: string; endpoint: string }) => Promise<void>;
}): Promise<void> {
  for (const row of input.rows) {
    if (!row.publicEndpoint) continue;
    if (row.endpoint === undefined) throw new Error("The approved cluster has no verified API endpoint.");
    const grant = eksReaderGrant(row.arn, input.account, input.installId);
    if (row.administrator?.sha256 !== grant.manifestSha256 || row.administrator.manifest !== grant.manifest) {
      throw new Error("The reader manifest differs from the approved plan.");
    }
    const target = { arn: row.arn, endpoint: row.endpoint };
    if (!row.administrator.accessPlan || !(await input.verifyGrant?.(row, grant))) {
      const command = row.administrator.accessPlan
        ? readerAccessCommand(row.arn, row.administrator.accessPlan, input.release)
        : recordedReleaseCommand("setup", "eks-access", [], input.release);
      throw new Error(`The cluster’s verified reader receipt is missing or differs from live access. Run ${command}.`);
    }
    if (row.prediction === "authentication" || row.manual === true) {
      await input.enroll(target);
      continue;
    }
    // A resume may reuse only a live readback of its committed entry.
    const client = input.client(row);
    const saved = await input.prepare(grant);
    if (saved !== null) {
      await verifyExistingReader(grant, saved.entryArn, client);
    } else {
      const entryArn = await createVerifiedReader(grant, client);
      await input.keep({ grant, entryArn });
    }
    await input.enroll(target);
  }
}

type ApplyReaderPort = Pick<
  Parameters<typeof applyApprovedEksReaderPlan>[0],
  "client" | "prepare" | "keep" | "enroll" | "verifyGrant"
>;

export interface EksReaderInstallAuthority {
  supportsRelease(releaseSha256: string): boolean;
  open(input: {
    planSha256: string;
    releaseSha256: string;
    installId: string;
    rows: readonly EksReaderPlanRow[];
  }): Promise<ApplyReaderPort>;
}
