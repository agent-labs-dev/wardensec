import { readTarget } from "../parse.js";
import type { Clock, Hand, Obj } from "./common.js";
import { blockAll, inverseOf, object, protectedTarget, requireState, same, verifiedWrites } from "./containment.js";

type PublicBlock = Record<keyof typeof blockAll, boolean>;
export interface BucketApi {
  getBlock(): Promise<{ region: string; block: PublicBlock | null }>;
  setBlock(region: string, block: PublicBlock | null): Promise<void>;
}
type Reader = Pick<BucketApi, "getBlock">;

function bucket(t: Obj) {
  const target = readTarget(t);
  requireState(
    target.type === "s3.bucket" && !protectedTarget(t) && !String(t.bucket).includes(".."),
    "ProtectedTarget",
  );
  return String(target.bucket);
}

function valid(x: unknown): x is PublicBlock {
  return object(x) && Object.keys(x).length === 4 && Object.keys(blockAll).every((k) => typeof x[k] === "boolean");
}

async function live(r: Reader) {
  const { region, block } = await r.getBlock();
  requireState(/^[a-z]{2}(-[a-z]+)+-[0-9]+$/.test(region) && (block === null || valid(block)), "BucketStateUnread");
  return { region, block };
}

export async function bucketIdentity(r: Reader, t: Obj) {
  const name = bucket(t);
  await live(r);
  return name;
}

interface Ports extends Clock {
  target: Obj;
  reader: Reader;
  verifiedBlock: (c: Obj) => boolean;
  writer: (c: Obj) => Pick<BucketApi, "setBlock">;
}

export function bucketHand(p: Ports): Hand {
  const t = p.target;
  function check(c: Obj) {
    bucket(t);
    const undo = c.op === "restore_public_access";
    requireState(
      (undo || c.op === "block_public_access") &&
        c.step === 0 &&
        c.account === t.account &&
        c.resource_arn === t.arn &&
        c.region === "global" &&
        same(c.params, undo ? {} : blockAll),
    );
    return undo;
  }
  async function state(_h: string, c: Obj) {
    const undo = check(c);
    const prior = c.recorded_prior;
    requireState(object(prior) && typeof prior.Region === "string", "PriorUnread");
    const { Region, ...flags } = prior;
    const before = same(flags, { Absent: true }) ? null : flags;
    requireState(before === null || valid(before), "PriorUnread");
    const { region, block } = await live(p.reader);
    requireState(region === Region, "BucketStateChanged");
    const to = undo ? before : blockAll;
    return {
      done: same(block, to),
      async send() {
        // Repair drift only after the original block was verified. Undo still requires the complete owned state.
        requireState(undo ? same(block, blockAll) : same(block, before) || p.verifiedBlock(c), "BucketStateChanged");
        await p.writer(c).setBlock(region, to);
      },
    };
  }
  return {
    ...verifiedWrites(p, "Bucket", state),
    async prior(_h, d) {
      requireState(!check({ ...d }));
      const { region, block } = await live(p.reader);
      return { Region: region, ...(block ?? { Absent: true }) };
    },
    inverse(_h, c) {
      requireState(!check(c));
      return inverseOf(c, "restore_public_access");
    },
  };
}

export async function observeBucket(reader: Reader, t: Obj): Promise<Obj> {
  bucket(t);
  const { block } = await live(reader);
  return {
    block_public_acls: block?.BlockPublicAcls ?? null,
    ignore_public_acls: block?.IgnorePublicAcls ?? null,
    block_public_policy: block?.BlockPublicPolicy ?? null,
    restrict_public_buckets: block?.RestrictPublicBuckets ?? null,
  };
}
