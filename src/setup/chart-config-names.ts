import { Buffer } from "node:buffer";
import { z } from "zod";
import { configSha16 } from "../chart/render-lite.js";
import { type AwsCaller, callAllPages } from "../install/aws-call.js";
import { gateDocs } from "../install/gate-docs.js";
import type { ValueEnv } from "../install/param-sources.js";
import { attestVpceIps, parseVpceIdsOutput } from "../install/values-sources.js";
import { sha256Hex } from "../model/primitives.js";
import { canonicalJson, type Json } from "../release/canon.js";
import { parseStock, stockKey } from "../release/stock.js";
import type { ReleaseDirPort } from "./a03.js";
import type { RuntimeSource } from "./runtime-proof.js";
import { stockManifestText } from "./stock.js";

const ObjectBytes = z.object({
  ContentLength: z.number().int().nonnegative(),
  Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
});

const Endpoints = z.object({
  VpcEndpoints: z.array(
    z.object({
      VpcEndpointId: z.string(),
      VpcId: z.string(),
      VpcEndpointType: z.string(),
      ServiceName: z.string(),
      NetworkInterfaceIds: z.array(z.string()).optional(),
    }),
  ),
});
const Interfaces = z.object({
  NetworkInterfaces: z.array(
    z.object({
      NetworkInterfaceId: z.string(),
      VpcId: z.string(),
      Description: z.string().optional(),
      RequesterManaged: z.boolean().optional(),
      InterfaceType: z.string().optional(),
      PrivateIpAddresses: z.array(z.object({ PrivateIpAddress: z.string() })).optional(),
    }),
  ),
});

export function chartConfigNames(
  docs: Required<Pick<ValueEnv["docs"], "config" | "logConfig" | "egressConfig">>,
  bundle: Record<string, string>,
): ReadonlyMap<string, string> {
  const documents: readonly (readonly [string, Readonly<Record<string, string>>])[] = [
    ["wardensec-config-", docs.config],
    ["wardensec-log-config-", docs.logConfig],
    ["wardensec-egress-config-", docs.egressConfig],
    ["wardensec-release-", bundle],
  ];
  return new Map(documents.map(([prefix, data]) => [prefix, prefix + configSha16({ ...data })]));
}

export async function endpointServices(aws: AwsCaller, region: string, vpc: string, output: string) {
  const ids = parseVpceIdsOutput(output);
  if (!ids.ok) throw new Error("A11 could not verify the approved VPC endpoints.");
  const endpoints = (
    await callAllPages(aws, "ec2", "DescribeVpcEndpoints", { VpcEndpointIds: ids.value }, Endpoints)
  ).flatMap((page) => page.VpcEndpoints);
  const eniIds = [...new Set(endpoints.flatMap((endpoint) => endpoint.NetworkInterfaceIds ?? []))];
  if (
    endpoints.length !== ids.value.length ||
    endpoints.some((endpoint) => endpoint.VpcId !== vpc) ||
    eniIds.length === 0
  )
    throw new Error("A11 could not verify the approved VPC endpoints.");
  const interfaces = (
    await callAllPages(aws, "ec2", "DescribeNetworkInterfaces", { NetworkInterfaceIds: eniIds }, Interfaces)
  ).flatMap((page) => page.NetworkInterfaces);
  if (interfaces.length !== eniIds.length || interfaces.some((eni) => eni.VpcId !== vpc))
    throw new Error("A11 could not verify the approved endpoint interfaces.");
  const pinned = attestVpceIps(
    region,
    ids.value,
    endpoints,
    new Map(interfaces.map((eni) => [eni.NetworkInterfaceId, eni])),
  );
  if (!pinned.ok) throw new Error("A11 could not verify the approved endpoint services.");
  return pinned.value.services;
}

/** Match the immutable stock manifest to the verified directory before deriving the release ConfigMap. */
async function installedBundle(aws: AwsCaller, account: string, bucket: string, dir: ReleaseDirPort) {
  const { text, json, sigs, roots } = dir.bytes;
  const release = dir.release.verified.release_sha256;
  if (sha256Hex(text) !== release) throw new Error("A11 could not verify the stored release text.");
  const rows = sigs.filter((entry) => entry.file !== "index.txt");
  const local = new Map(rows.map((entry) => [sha256Hex(entry.bytes), entry.bytes]));
  const manifest = await aws.call(
    "s3",
    "GetObject",
    { Bucket: bucket, Key: stockKey(release), ExpectedBucketOwner: account },
    ObjectBytes,
  );
  if (manifest.ContentLength > 1024 * 1024) throw new Error("A11 could not verify the stock manifest.");
  const held = parseStock(await manifest.Body.transformToByteArray());
  const planned = parseStock(
    Buffer.from(
      stockManifestText([
        "json sha256:" + sha256Hex(json),
        ...rows.map((entry) => "sig " + entry.file + " " + entry.kid + " sha256:" + sha256Hex(entry.bytes)),
        ...roots.map(({ serial, bytes }) => "root " + serial + " sha256:" + sha256Hex(bytes)),
      ]),
    ),
  );
  if (
    !held ||
    !planned ||
    canonicalJson([held.json, held.sigs["release.txt"], held.sigs.root, [...held.roots]] as Json) !==
      canonicalJson([planned.json, planned.sigs["release.txt"], planned.sigs.root, [...planned.roots]] as Json)
  )
    throw new Error("A11 could not verify the stored release signatures and roots.");
  const files = new Map<string, Uint8Array>([
    ["release.txt", text],
    ["release.json", json],
  ]);
  for (const [i, digest] of held.sigs["release.txt"].entries()) {
    const bytes = local.get(digest);
    if (!bytes) throw new Error("A11 could not verify a stored release signature.");
    files.set("release.txt.sig-" + (i + 1), bytes);
  }
  for (const { serial, bytes } of roots) if (serial !== 1) files.set("root-" + serial + ".txt", bytes);
  for (const [i, digest] of held.sigs.root.entries()) {
    const bytes = local.get(digest);
    if (!bytes) throw new Error("A11 could not verify a stored root signature.");
    files.set("root.sig-" + (i + 1), bytes);
  }
  return Object.fromEntries(
    [...files].map(([name, bytes]) => {
      if (!bytes.every((byte) => byte === 9 || byte === 10 || (byte >= 32 && byte <= 126)))
        throw new Error("A11 could not verify the text of the stored release bundle.");
      return [name, Buffer.from(bytes).toString("latin1")];
    }),
  );
}

export async function approvedChartConfigNames(input: {
  aws: AwsCaller;
  scope: { account: string; region: string; installId: string };
  dir: ReleaseDirPort;
  base: RuntimeSource;
  hub: RuntimeSource;
  cluster: RuntimeSource;
  edge: RuntimeSource;
}) {
  const { aws, scope, dir, base, hub, cluster, edge } = input;
  const bucket = base.outputs.ReleaseBucketName;
  if (bucket !== "wardensec-release-" + scope.account + "-" + scope.installId)
    throw new Error("A11 could not verify the approved release bucket.");
  const vpc = hub.parameters.VpcId;
  const endpoints = hub.outputs.VpceIds;
  if (!vpc || !endpoints) throw new Error("A11 could not verify the approved endpoint services.");
  const services = await endpointServices(aws, scope.region, vpc, endpoints);
  const env: ValueEnv = {
    context: { accountId: scope.account, region: scope.region },
    outputs: {
      base: base.outputs,
      hub: hub.outputs,
      cluster: cluster.outputs,
      edge: edge.outputs,
    },
    estate: {
      "gate.region": { ok: true, value: scope.region },
      "authority.watchAccounts": { ok: true, value: [scope.account] },
      "network.endpointServices": { ok: true, value: services },
    },
    keeper: { gitopsServiceAccount: "", esoServiceAccount: "" },
    release: {},
    docs: {},
    params: [
      {
        stack: "hub",
        name: "OrgId",
        shown: hub.parameters.OrgId ?? "",
        class: "derived",
        value_sha256: "",
      },
    ],
  };
  const documents = gateDocs(env);
  if (!documents.ok) throw new Error("A11 could not verify the chart configuration: " + documents.reasons.join(", "));
  return chartConfigNames(documents.docs, await installedBundle(aws, scope.account, bucket, dir));
}
