import { z } from "zod";
import { awsVersionOrNull, isoOrNull } from "./eks-versions.js";

// Machine images in use. DescribeImages answers for the AMI ids instances run from, whoever owns them.

export const AMI_OWNER_CLASSES = ["aws", "marketplace", "own", "other"] as const;
export type AmiOwnerClass = (typeof AMI_OWNER_CLASSES)[number];
export const AMI_FAMILIES = ["eks_optimized", "amazon_linux", "bottlerocket"] as const;
export type AmiFamily = (typeof AMI_FAMILIES)[number];

// DescribeImages filters allow 200 values; the call is made per chunk.
export const AMI_ID_CHUNK = 200;

export function amiIdOrNull(v: unknown): string | null {
  if (typeof v !== "string" || !v.startsWith("ami-")) return null;
  const hex = v.slice(4);
  if (hex.length < 8 || hex.length > 17) return null;
  for (let i = 0; i < hex.length; i++) {
    const c = hex.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return null;
  }
  return v;
}

export const AmiImagesPage = z.looseObject({
  Images: z
    .array(
      z.looseObject({
        ImageId: z.string().optional(),
        OwnerId: z.string().optional(),
        ImageOwnerAlias: z.string().optional(),
        Name: z.string().optional(),
        CreationDate: z.string().optional(),
        DeprecationTime: z.string().optional(),
        State: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
export type AmiImagesPage = z.infer<typeof AmiImagesPage>;
// The fields read, without the schema's index signature: the SDK's own Image type satisfies it.
export interface AmiImageRaw {
  ImageId?: string | undefined;
  OwnerId?: string | undefined;
  ImageOwnerAlias?: string | undefined;
  Name?: string | undefined;
  CreationDate?: string | undefined;
  DeprecationTime?: string | undefined;
}

export interface AmiFacts {
  image_id: string;
  owner_class: AmiOwnerClass;
  family: AmiFamily | null;
  // The AWS release of the family ("2023.5.20240805.0", "v20240807", "1.20.3"), grammar-checked.
  release: string | null;
  // EKS-optimised and Bottlerocket images name the Kubernetes version they were built for.
  k8s_version: string | null;
  created_at: string | null;
  age_days: number | null;
  deprecation_time: string | null;
  // DeprecationTime has passed (AWS says the image is deprecated); null with no DeprecationTime.
  deprecated: boolean | null;
}

function allDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return false;
  }
  return true;
}

// "1.29" or "1.20.3": exactly `n` numeric parts.
function dotted(s: string, n: number): boolean {
  const parts = s.split(".");
  return parts.length === n && parts.every(allDigits);
}

interface Family {
  family: AmiFamily;
  release: string | null;
  k8s: string | null;
}

// Name formats AWS publishes; matched by prefix and by token, never by search.
function familyOf(name: string): Family | null {
  if (name.length > 128) return null;
  const tokens = name.split("-");
  if (name.startsWith("al2023-ami-")) {
    const rel = tokens.find((t) => t.startsWith("2023.") && dotted(t, 4));
    return { family: "amazon_linux", release: rel === undefined ? null : awsVersionOrNull(rel), k8s: null };
  }
  if (name.startsWith("amzn2-ami-")) {
    const rel = tokens.find((t) => t.startsWith("2.0.") && dotted(t, 4));
    return { family: "amazon_linux", release: rel === undefined ? null : awsVersionOrNull(rel), k8s: null };
  }
  if (name.startsWith("amazon-eks-")) {
    const build = tokens.find((t) => t.length === 9 && t.startsWith("v") && allDigits(t.slice(1)));
    const k8s = tokens.find((t) => dotted(t, 2));
    return {
      family: "eks_optimized",
      release: build === undefined ? null : awsVersionOrNull(build),
      k8s: k8s === undefined ? null : awsVersionOrNull(k8s),
    };
  }
  if (name.startsWith("bottlerocket-")) {
    const rel = tokens.find((t) => t.startsWith("v") && dotted(t.slice(1), 3));
    const at = tokens.indexOf("k8s");
    const k8s = at === -1 ? undefined : tokens[at + 1];
    return {
      family: "bottlerocket",
      release: rel === undefined ? null : awsVersionOrNull(rel.slice(1)),
      k8s: k8s !== undefined && dotted(k8s, 2) ? awsVersionOrNull(k8s) : null,
    };
  }
  return null;
}

export function ownerClassOf(img: AmiImageRaw, account: string): AmiOwnerClass {
  if (img.ImageOwnerAlias === "amazon") return "aws";
  if (img.ImageOwnerAlias === "aws-marketplace") return "marketplace";
  return img.OwnerId === account ? "own" : "other";
}

const DAY_MS = 86_400_000;

export function amiFactsOf(img: AmiImageRaw, account: string, nowMs: number): AmiFacts | null {
  const image_id = amiIdOrNull(img.ImageId);
  if (image_id === null) return null;
  const owner_class = ownerClassOf(img, account);
  // The Name is read only for an image AWS itself published (owner alias "amazon").
  const fam = owner_class === "aws" && img.Name !== undefined ? familyOf(img.Name) : null;
  const created = img.CreationDate === undefined ? null : isoOrNull(new Date(img.CreationDate));
  const deprecation = img.DeprecationTime === undefined ? null : isoOrNull(new Date(img.DeprecationTime));
  return {
    image_id,
    owner_class,
    family: fam?.family ?? null,
    release: fam?.release ?? null,
    k8s_version: fam?.k8s ?? null,
    created_at: created,
    age_days: created === null ? null : Math.max(0, Math.floor((nowMs - Date.parse(created)) / DAY_MS)),
    deprecation_time: deprecation,
    deprecated: deprecation === null ? null : Date.parse(deprecation) <= nowMs,
  };
}

export const AMI_PLATFORM_NAME: Readonly<Record<AmiFamily, string>> = {
  eks_optimized: "ami/eks-optimized",
  amazon_linux: "ami/amazon-linux",
  bottlerocket: "ami/bottlerocket",
};
