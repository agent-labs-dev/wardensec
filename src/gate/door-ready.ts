// Pre-genesis console health check for creating a missing owner or recovering an uncertain invitation.

export interface PreGenesisHealthArgs {
  readonly onEcs: boolean;
  readonly installedRuntime: () => Promise<{ readonly params: Readonly<Record<string, string>> } | null>;
  readonly ecsFullRelease: (sha: string) => Promise<{ readonly release: unknown } | { readonly code: string }>;
  readonly ecsHealthAt: (release: never) => Promise<{ readonly kind: string }>;
  readonly hubReleaseSha: () => Promise<string | undefined>;
  readonly podsAtRelease: (sha: string) => Promise<{ readonly console: string } | null>;
}

export function makeOwnerConsoleReady(args: PreGenesisHealthArgs): () => Promise<boolean> {
  return async () => {
    if (args.onEcs) {
      const live = await args.installedRuntime().catch(() => null);
      const sha = live?.params.ReleaseSha256;
      if (sha === undefined || sha === "") return false;
      const loaded = await args.ecsFullRelease(sha).catch(() => null);
      if (loaded === null || "code" in loaded) return false;
      return (await args.ecsHealthAt(loaded.release as never).catch(() => null))?.kind === "proven";
    }
    const sha = await args.hubReleaseSha().catch(() => undefined);
    if (sha === undefined || sha === "") return false;
    const live = await args.podsAtRelease(sha).catch(() => null);
    return live !== null && live.console === "settled";
  };
}

export function makePeopleKeyReader(
  getSecret: (name: string) => Promise<string>,
  installId: string,
  pattern: RegExp,
): () => Promise<Uint8Array> {
  return async () => {
    const text = await getSecret(`wardensec/${installId}/people-key`);
    if (!pattern.test(text)) throw new RangeError("the people key is not 64 hex characters");
    return new Uint8Array(Buffer.from(text, "hex"));
  };
}
