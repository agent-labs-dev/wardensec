export const RESERVED_TLDS: ReadonlySet<string> = new Set([
  // RFC 2606 / RFC 6761 and the names that never resolve on the public internet.
  "invalid",
  "test",
  "localhost",
  "example",
  "local",
  "localdomain",
  "internal",
  "arpa",
  "onion",
  "home",
  "lan",
  // Kubernetes' own suffixes, which are cluster-local by construction.
  "svc",
  "cluster",
]);
export const RESERVED_DOMAINS: ReadonlySet<string> = new Set([
  "example.com",
  "example.net",
  "example.org",
  "example.edu",
]);

// Vendors this product addresses on purpose: an AWS service endpoint, a Kubernetes API group, a registry it pulls from,
// a CA it checks for in a CAA record, a federation host it recognises, a webhook host a secret detector has to name, a
// standard it cites.
export const VENDORS: ReadonlySet<string> = new Set([
  // Match the registrable domain of the AWS SDK suffix api.amazonwebservices.com.cn.
  "amazonaws.com",
  "amazonaws.com.cn",
  "amazonwebservices.com.cn",
  "amazon.com",
  "amazoncognito.com",
  "cloudfront.net",
  "awsstatic.com",
  "amazontrust.com",
  "awstrust.com",
  // Kubernetes and the operators whose CRDs the collectors name
  "kubernetes.io",
  "k8s.io",
  "argoproj.io",
  "fluxcd.io",
  "external-secrets.io",
  "cert-manager.io",
  "coreos.com",
  "traefik.io",
  "istio.io",
  "linkerd.io",
  "datadoghq.com",
  "sigstore.dev",
  // the in-toto Statement type URI the release provenance carries
  "in-toto.io",
  "opencontainers.org",
  "cncf.io",
  "helm.sh",
  "karpenter.sh",
  // the SSH key-type identifier `sk-ssh-ed25519@openssh.com`, named by the distribution design for terminal signatures
  "openssh.com",
  // the declared source of the ASN prefix table: PDDL-licensed, read only by tools/build-asn.ts
  "iptoasn.com",
  // the shared token issuers AWS documents a tenant claim for, matched in role trusts (src/rules/core/V-009.ts)
  "vercel.com",
  "pulumi.com",
  "sandboxes.cloud",
  // source hosting: the installer parses these, and refuses the ones that are not GitHub
  "github.com",
  "githubusercontent.com",
  "github.io",
  "gitlab.com",
  "git-scm.com",
  // registries and toolchain
  "docker.io",
  "docker.com",
  "gcr.io",
  "ghcr.io",
  "quay.io",
  "microsoft.com",
  "elastic.co",
  "npmjs.org",
  "npmjs.com",
  // The public package registries a malicious-package match compares repository URLs against (src/vulns/match).
  "pypi.org",
  "pythonhosted.org",
  "maven.org",
  "golang.org",
  "rubygems.org",
  "nuget.org",
  "packagist.org",
  "hex.pm",
  "ubuntu.com",
  "canonical.com", // people.canonical.com: Ubuntu's security tracker, a source the ECR scanner reads
  "debian.org",
  "debian.net", // metasnap.debian.net: the index over snapshot.debian.org the feed reads Debian times from
  // the distro advisory sources the vendor feed builder reads
  "amazonlinux.com",
  "alpinelinux.org",
  "redhat.com",
  // the registries and archives whose publish times the vendor feed builder reads
  "launchpad.net",
  "nuget.org",
  "golang.org",
  "packagist.org",
  "pypi.org",
  "rubygems.org",
  "maven.org",
  "nodejs.org",
  "typescriptlang.org",
  "biomejs.dev",
  "vitest.dev",
  "tidelift.com",
  "opencollective.com",
  // the transports and the credentials the detectors recognise
  "slack.com",
  "slack-edge.com",
  "discord.com",
  "office.com",
  "googleusercontent.com",
  "google.com",
  "facebook.com",
  "terraform.io",
  "openrouter.ai",
  "anthropic.com",
  "cloudflare.com",
  "cloudflareaccess.com",
  "cloudflare-dns.com",
  "letsencrypt.org",
  // the OIDC issuers whose shared-host trust the live rules read (src/lane/rules/lr-policy.ts)
  "buildkite.com",
  "codefresh.io",
  "datachain.ai",
  "pulumi.com",
  "sandboxes.cloud",
  "scalr.io",
  "shisho.dev",
  "upbound.io",
  "vercel.com",
  // standards and published data
  "iana.org",
  "publicsuffix.org",
  "ietf.org",
  "rfc-editor.org",
  "json-schema.org",
  "w3.org",
  "mozilla.org",
  "apache.org",
  "opensource.org",
  "unicode.org",
  "nist.gov",
  "mitre.org",
  "owasp.org",
  "tldrlegal.com",
  // the vendor feed builder's sources and its R2 copy, read only by infra/vendor/feed in the vendor's own account,
  // never by an install
  "osv.dev",
  "googleapis.com",
  "crates.io",
  "first.org",
  "empiricalsecurity.com",
  "cloudflarestorage.com",
  // the curation sources a curated record may cite and the ingester polls (infra/vendor/feed/sources.yaml)
  "openwall.com",
  "seclists.org",
  "php.net",
  "nginx.org",
  "openssl.org",
  "postgresql.org",
  "python.org",
  // the product's own domain: the annotation namespace and the security contact.
  "wardensec.ai",
]);

// Suffixes of more than one label, so the registrable domain is the last three: without these, example.co.uk registers
// as co.uk and passes on a rule it should not need.
export const MULTI_LABEL_SUFFIXES: ReadonlySet<string> = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "or.jp",
  "ne.jp",
  "com.br",
  "com.cn",
  "com.mx",
  "co.in",
  "co.za",
  "com.sg",
  "com.hk",
  "com.tw",
  "com.tr",
  "co.kr",
  "com.ar",
]);

// A token is only read as a hostname when its last label is one of these. See "what it cannot see" above for the TLDs
// deliberately left out and what that costs.
export const HOST_TLDS: ReadonlySet<string> = new Set([
  ...RESERVED_TLDS,
  ...`com net org io co dev app cloud xyz ai gg biz pro shop inc ltd llc mobi tv us eu uk de fr nl se ch es pl ru
      cn jp kr br mx za sg hk tw tr ar ca au nz ie pt fi dk cz gr il ae sa cl th ph vn sh`.split(/\s+/),
]);

// Property paths in this repository's own source that parse as hostnames under the TLDs above.
export const PROPERTY_PATHS: ReadonlySet<string> = new Set([
  "spec.org", // src/rules/posture/V-011a.ts
  "options.ca", // a TLS client option's property path
  "opts.ca", // src/awslite/http.ts
  "endpoint.ca", // src/install/kube/client.ts
  "group.app", // src/install/checks/r11-deploy.ts
  "target.cloud", // src/verifier/judge/evidence.ts
]);

// A token shaped like a hostname, with a scheme in front or none.
export const HOST_RE = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b/gi;

export function registrableDomain(host: string): string {
  const labels = host.toLowerCase().split(".").filter(Boolean);
  if (labels.length < 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join(".");
  return lastTwo;
}

export function domainAllowed(host: string): boolean {
  const labels = host.toLowerCase().split(".").filter(Boolean);
  const tld = labels[labels.length - 1] ?? "";
  if (RESERVED_TLDS.has(tld)) return true;
  const registrable = registrableDomain(host);
  if (registrable === "" || !registrable.includes(".")) return true;
  // A multi-label public suffix standing alone (`com.au`) is a suffix, not somebody's domain.
  if (MULTI_LABEL_SUFFIXES.has(registrable)) return true;
  if (RESERVED_DOMAINS.has(registrable)) return true;
  // The reserved second-level name under any suffix: example.co.uk, and the "some other example" a test needs when it
  // has to show two registrable domains that differ.
  const own = registrable.split(".")[0] ?? "";
  if (/(?:^|-)example(?:-|$)/.test(own)) return true;
  // A one- or two-character second level is a property path (`v.org`, `a.id`) far more often than an address, and
  // refusing them would report this repository's own code line by line.
  if (own.length < 3) return true;
  if (VENDORS.has(registrable)) return true;
  // Route 53 delegation sets: ns-N.awsdns-NN.{com,net,org,co.uk}, AWS's names in every account.
  return /^awsdns-\d\d\.(?:com|net|org|co\.uk)$/.test(registrable);
}

// Static badges are public README assets. The provider is only allowed in these image URLs.
export function isPublicReadmeBadge(rel: string, text: string, hostnameOffset: number): boolean {
  const imagePrefix = ' src="https://';
  return (
    rel === "README.md" &&
    text.slice(hostnameOffset - imagePrefix.length, hostnameOffset) === imagePrefix &&
    /^img\.shields\.io\/badge\//.test(text.slice(hostnameOffset))
  );
}

// Every token in `text` that reads as a registrable domain outside the reserved, vendor and fixture names: a domain
// written with or without a scheme.
export function bareHosts(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(HOST_RE)) {
    const index = m.index as number;
    // A percent-encoded separator (%40, %2F) leaves two hex digits glued to the front of the host.
    const host = text[index - 1] === "%" ? m[0].slice(2) : m[0];
    const tld = host.toLowerCase().split(".").pop() ?? "";
    if (!HOST_TLDS.has(tld)) continue;
    if (PROPERTY_PATHS.has(host.toLowerCase())) continue;
    if (domainAllowed(host)) continue;
    out.add(host.toLowerCase());
  }
  return [...out].sort();
}
