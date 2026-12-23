import type { RawPage } from "../../collectors/aws/types.js";
import { NODE_PORT_NETWORK_SCOPE } from "../../model/evidence.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import { isRunningAttributedNode, NODE_PORT_NODE_MAX } from "../../model/node-port.js";
import type { KindItem } from "../pages.js";
import { canonicalOrder } from "./order.js";

// ec2 pages → the per-kind items normalise/kinds.ts describes (stage 2 → 3), the ec2 arm of ScopeJoin.

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function buffered(raw: Obj, page: Pick<RawPage, "source" | "observed_at">): Buffered {
  return { raw, source: page.source, observed_at: page.observed_at };
}

export function isEc2Page(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "ec2";
}

const LT_ID_TAG = "aws:ec2launchtemplate:id";
const LT_VERSION_TAG = "aws:ec2launchtemplate:version";
// DescribeInstances carries no LaunchTemplate object; EC2 stamps the template an instance launched from as reserved
// `aws:` tags (the prefix is refused on user writes), so they are lifted into the shape kinds.ts reads (V-013a's
// EKS-node attribution).
function withLaunchTemplate(i: Obj): Obj {
  if (obj(i.LaunchTemplate) !== undefined) return i;
  const tags = list(i.Tags);
  const id = str(tags.find((t) => t.Key === LT_ID_TAG)?.Value);
  if (id === undefined) return i;
  const version = str(tags.find((t) => t.Key === LT_VERSION_TAG)?.Value);
  const template: Obj = version === undefined ? { LaunchTemplateId: id } : { LaunchTemplateId: id, Version: version };
  return { ...i, LaunchTemplate: template };
}

export class Ec2Join {
  // Pages that carry no kind, counted per API.
  readonly unmapped: Record<string, number> = {};
  // Listed resources that left without an item because their attribute read never arrived, counted per kind.
  readonly unjoined: Record<string, number> = {};
  private readonly snapshots = new Map<string, Buffered>();
  private readonly snapshotPermissions = new Map<string, JsonValue[]>();
  private readonly images = new Map<string, Buffered>();
  private readonly imagePermissions = new Map<string, JsonValue[]>();
  private readonly networkNodes: Buffered[] = [];
  private readonly nodeSubnets = new Map<string, Buffered>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case "ec2:DescribeInstances":
        return list(body.Reservations)
          .flatMap((r) => list(r.Instances))
          .flatMap((i) => {
            if (this.networkNodes.length < NODE_PORT_NODE_MAX && isRunningAttributedNode(i)) {
              this.networkNodes.push(buffered(i, page));
              return [];
            }
            return [item("ec2.instance", withLaunchTemplate(i), page)];
          });
      // The collector already joined each pair's type onto its instances; the listing itself carries no kind.
      case "ec2:DescribeKeyPairs":
        return [];
      case "ec2:GetInstanceMetadataDefaults":
        return [item("ec2.imds_defaults", obj(body.AccountLevel) ?? {}, page)];
      case "ec2:DescribeSecurityGroups":
        return list(body.SecurityGroups).map((g) => item("ec2.security_group", g, page));
      case "ec2:DescribeIamInstanceProfileAssociations":
        return list(body.IamInstanceProfileAssociations).map((a) => item("ec2.instance_profile_assoc", a, page));
      case "ec2:DescribeAddresses":
        return list(body.Addresses).map((a) => item("ec2.address", a, page));
      case "ec2:DescribeNatGateways":
        return list(body.NatGateways).map((g) => item("ec2.nat_gateway", g, page));
      case "ec2:DescribeVpcEndpoints":
        return list(body.VpcEndpoints).map((e) => item("ec2.vpc_endpoint", e, page));
      case "ec2:DescribeNetworkInterfaces":
        return list(body.NetworkInterfaces).map((n) => item("ec2.eni", n, page));
      case "ec2:DescribeRouteTables":
        if (page.source.request.Scope === NODE_PORT_NETWORK_SCOPE) {
          for (const raw of list(body.nodePortSubnets)) {
            const vpc = str(raw.vpc);
            const subnet = str(raw.subnet);
            if (vpc !== undefined && subnet !== undefined)
              this.nodeSubnets.set(`${vpc}/${subnet}`, buffered(raw, page));
          }
        }
        return [];
      case "ec2:GetSnapshotBlockPublicAccessState":
        return [item("ec2.snapshot_block_public_access", body, page)];
      case "ec2:GetEbsEncryptionByDefault":
        return [item("ec2.ebs_defaults", body, page)];
      case "ec2:DescribeVolumes":
        return list(body.Volumes).map((v) => item("ec2.volume", v, page));
      case "ec2:DescribeSnapshots": {
        for (const s of list(body.Snapshots)) {
          const id = str(s.SnapshotId);
          if (id !== undefined) this.snapshots.set(id, buffered(s, page));
        }
        return [];
      }
      case "ec2:DescribeSnapshotAttribute": {
        const id = str(body.SnapshotId);
        // The page exists only when the read succeeded, so a missing list is an empty one. Permission lists are sets:
        // sorted so API order never moves the hash.
        if (id !== undefined) {
          this.snapshotPermissions.set(
            id,
            canonicalOrder(Array.isArray(body.CreateVolumePermissions) ? body.CreateVolumePermissions : []),
          );
        }
        return [];
      }
      case "ec2:DescribeImages": {
        // The in-use read (Filter image-id) answers for images of any owner and carries no sharing attribute: its facts
        // leave through the collector's result, and it must never join the self-owned sharing records.
        if (page.source.request.Filter === "image-id") {
          this.count(this.unmapped, "ec2:DescribeImages/in-use");
          return [];
        }
        for (const i of list(body.Images)) {
          const id = str(i.ImageId);
          if (id !== undefined) this.images.set(id, buffered(i, page));
        }
        return [];
      }
      case "ec2:DescribeImageAttribute": {
        const id = str(body.ImageId);
        if (id !== undefined) {
          this.imagePermissions.set(
            id,
            canonicalOrder(Array.isArray(body.LaunchPermissions) ? body.LaunchPermissions : []),
          );
        }
        return [];
      }
      default:
        this.count(this.unmapped, page.source.api);
        return [];
    }
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const n of this.networkNodes) {
      const network = n.raw.NetworkInterfaces;
      const raw = !Array.isArray(network)
        ? n.raw
        : {
            ...n.raw,
            NetworkInterfaces: network.map((value) => {
              const eni = obj(value);
              const subnet =
                eni === undefined ? undefined : this.nodeSubnets.get(`${str(n.raw.VpcId)}/${str(eni.SubnetId)}`);
              return subnet === undefined || eni === undefined
                ? value
                : {
                    ...eni,
                    NodePortNetwork: {
                      ...subnet.raw,
                      inventory_sha256: subnet.source.response_sha256,
                      inventory_observed_at: subnet.observed_at,
                    },
                  };
            }),
          };
      out.push(item("ec2.instance", withLaunchTemplate(raw), n));
    }
    this.networkNodes.length = 0;
    this.nodeSubnets.clear();
    for (const [id, s] of this.snapshots) {
      const permissions = this.snapshotPermissions.get(id);
      if (permissions === undefined) {
        this.count(this.unjoined, "ec2.snapshot");
        continue;
      }
      out.push(item("ec2.snapshot", { ...s.raw, CreateVolumePermissions: permissions }, s));
    }
    for (const [id, i] of this.images) {
      const permissions = this.imagePermissions.get(id);
      if (permissions === undefined) {
        this.count(this.unjoined, "ec2.image");
        continue;
      }
      out.push(item("ec2.image", { ...i.raw, LaunchPermissions: permissions }, i));
    }
    this.snapshots.clear();
    this.snapshotPermissions.clear();
    this.images.clear();
    this.imagePermissions.clear();
    return out;
  }

  private count(table: Record<string, number>, key: string): void {
    table[key] = (table[key] ?? 0) + 1;
  }
}
