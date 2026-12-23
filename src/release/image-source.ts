// The signed launcher floor also selects image delivery. Launcher 3 is the first to carry both
// layouts to setup. Older releases retain their original repository during refresh and rollback.
export const INSTALL_IMAGE_LAUNCHER = 3;

export const usesInstallImage = (release: { readonly min_launcher: number }): boolean =>
  release.min_launcher >= INSTALL_IMAGE_LAUNCHER;

export function imageRepository(installId: string): string {
  if (!/^[a-z2-7]{8}$/.test(installId)) throw new Error("not an install id");
  return `wardensec/${installId}/wardensec`;
}

export function installImageRepositoryUri(account: string, region: string, installId: string): string {
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  return `${account}.dkr.ecr.${region}.${suffix}/${imageRepository(installId)}`;
}

// A signed chart for installer import must refuse a cache render from an older gate.
// The reserved registry host is only for offline reference and ECS contract renders. The executor checks the live URI.
export const INSTALL_IMAGE_REF_PATTERN = String.raw`^(?:[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/wardensec/[a-z2-7]{8}/wardensec@sha256:[0-9a-f]{64}|registry\.invalid/wardensec@sha256:[0-9a-f]{64})$`;
