import { loadPinnedPsl, type PublicSuffixList } from "./psl.js";

// The console's two addresses: one pure function shared by the config schema, the renderer, the launch helper, setup
// and the Connect tool, held by one fixture table (src/model/__fixtures__/hostnames.ts).

export const HOSTNAME_PATTERN = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// The two fixed labels under the product zone.
export const CONSOLE_LABEL = "console";
export const SIGNING_LABEL = "sign";
export const CONSOLE_HOSTNAME_MAX_CHARS = 64;
export const CONSOLE_CERTIFICATE_LIMIT = `AWS ACM limits console.<zone> to ${CONSOLE_HOSTNAME_MAX_CHARS} characters on the certificate`;
export const SIGNING_HOSTNAME_MAX_CHARS = 124;
export const ISSUE_MAX_CHARS = 400;

const CLIP_CHARS = 64;

function clip(s: string): string {
  return s.length <= CLIP_CHARS ? s : `${s.slice(0, CLIP_CHARS - 1)}…`;
}

function sentence(s: string): string {
  return s.length <= ISSUE_MAX_CHARS ? s : `${s.slice(0, ISSUE_MAX_CHARS - 1)}…`;
}

// The console's address in a product zone: console.<zone>.
export function consoleHostnameFor(zone: string): string {
  return `${CONSOLE_LABEL}.${zone}`;
}

// The signing page's address in a product zone: sign.<zone>.
export function signingHostnameFor(zone: string): string {
  return `${SIGNING_LABEL}.${zone}`;
}

export function registrableDomain(host: string, psl: PublicSuffixList = loadPinnedPsl()): string | null {
  return psl.registrableDomain(host);
}

function shapeIssues(consoleHost: string, signer: string, zone: string): { issues: string[]; shapes: boolean } {
  const issues: string[] = [];
  let shapes = true;
  for (const [what, host] of [
    ["console address", consoleHost],
    ["signing address", signer],
    ["zone", zone],
  ] as const) {
    if (!HOSTNAME_PATTERN.test(host)) {
      issues.push(`The ${what} "${clip(host)}" is not a lower-case DNS name.`);
      shapes = false;
    }
  }
  if (consoleHost === signer) {
    issues.push(
      "The console and the signing page need different addresses: the console must not serve the signing page.",
    );
  } else if (consoleHost.endsWith(`.${signer}`)) {
    issues.push(
      "The console address cannot sit under the signing address: the console could then ask your passkeys to sign.",
    );
  }
  const expectedConsole = consoleHostnameFor(zone);
  const expectedSigner = signingHostnameFor(zone);
  if (consoleHost !== expectedConsole) {
    issues.push(`The console address must be ${clip(expectedConsole)}, not ${clip(consoleHost)}.`);
  }
  if (signer !== expectedSigner) {
    issues.push(`The signing address must be ${clip(expectedSigner)}, not ${clip(signer)}.`);
  }
  if (expectedConsole.length > CONSOLE_HOSTNAME_MAX_CHARS) {
    issues.push(`${CONSOLE_CERTIFICATE_LIMIT}. Choose a shorter zone.`);
  }
  if (expectedSigner.length > SIGNING_HOSTNAME_MAX_CHARS) {
    issues.push(
      `${clip(expectedSigner)} is ${expectedSigner.length} characters; keep sign.<zone> within ${SIGNING_HOSTNAME_MAX_CHARS} so the load balancer's host rule (128) accepts it. Choose a shorter zone.`,
    );
  }
  return { issues, shapes };
}

/**
 * The rules hostnameIssues holds that need no public suffix list: the three names' shapes, the console and signing
 * addresses distinct and not nested, each the zone's own, and both addresses short enough.
 */
export function hostnameShapeIssues(consoleHost: string, signer: string, zone: string): string[] {
  return shapeIssues(consoleHost, signer, zone).issues.map(sentence);
}

// Every reason the pair cannot serve as the console and the signing page for this zone, one sentence of at most 400
// characters each; empty when it can. Throws PublicSuffixListError when the pinned list cannot be read.
export function hostnameIssues(consoleHost: string, signer: string, zone: string, psl?: PublicSuffixList): string[] {
  const { issues, shapes } = shapeIssues(consoleHost, signer, zone);
  if (shapes) {
    const list = psl ?? loadPinnedPsl();
    const zoneSite = list.registrableDomain(zone);
    if (list.isPublicSuffix(zone) || zoneSite === null || list.isPublicSuffix(zoneSite)) {
      issues.push(
        `${clip(zone)} is a public suffix, so every name under it is its own site and the signing page could not hand a signature back. Choose a zone under a domain you own.`,
      );
    } else {
      const consoleSite = list.registrableDomain(consoleHost);
      const signerSite = list.registrableDomain(signer);
      if (consoleSite === null || signerSite === null) {
        const host = consoleSite === null ? consoleHost : signer;
        issues.push(
          `${clip(host)} is itself a public suffix, so it has no registrable domain to share with the other address. Choose another zone.`,
        );
      } else if (consoleSite !== signerSite) {
        issues.push(
          `Both addresses must share one registrable domain so the signing page can hand the signature back: ${clip(consoleHost)} belongs to ${clip(consoleSite)} and ${clip(signer)} to ${clip(signerSite)}.`,
        );
      }
    }
  }
  return issues.map(sentence);
}

// Name-server sets as Route 53 and public DNS spell them: case, one trailing dot and order ignored.
export function sameNameServerSet(a: readonly string[], b: readonly string[]): boolean {
  const norm = (list: readonly string[]) => new Set(list.map((s) => s.trim().toLowerCase().replace(/\.$/, "")));
  const left = norm(a);
  const right = norm(b);
  return left.size === right.size && [...left].every((ns) => right.has(ns));
}
