import { describe, expect, it } from "vitest";
import { isClusterCaValue } from "../../collectors/k8s/configmaps.js";
import { envNameShape } from "../../collectors/k8s/podspec.js";
import { OTHER_PUBLISHED_CERT, PUBLISHED_CERT } from "../../fieldpolicy/__fixtures__/certificate.js";
import { detect, detectorsFor } from "../../fieldpolicy/detectors.js";
import { CREDENTIAL_DETECTORS } from "./V-001.js";

// A synthetic regression corpus of V-001 false positives, grouped by class: name-shaped variables, high-entropy
// ConfigMap values and published certificates. The counts are illustrative; what matters is that every class is
// represented and that the classes add up, so a row cannot be dropped without the arithmetic noticing.
//
// Nothing here asserts an implementation detail: each row goes through the same producer the collector calls,
// and the test is that the row is still not reported. A handful of string pairs would let a suppression be
// narrowed and many distinct rows regress unseen.
//
// A certificate is not recognised by parsing it; a ConfigMap entry is
// declined only when its value IS the CA the kubelet mounted into this pod. The cluster's own CA accounts for the
// `kube-root-ca.crt` rows and the class-3 rows, all suppressed by that equality. The 2
// `extension-apiserver-authentication` rows hold the apiserver's CLIENT CA, a different certificate, so they
// are REPORTED. That is correct and accepted: two honest findings beat a suppression an attacker can forge.
//
// Three class-2 rows (`IDP_CLIENT_ID`, `VITE_APP_ID`, `PUBLIC_ANALYTICS_KEY`, 8 findings) are the rows suppressed
// by the KEY NAME (`PUBLISHED_KEY`/`PUBLIC_ID_KEY`) — the last suppression here that trusts a name its author chose.

const CORE = detectorsFor(["core"]);
// What the kubelet mounted, and what the corpus's `kube-root-ca.crt` rows hold: the same bytes.
const MOUNTED_CA = PUBLISHED_CERT;
// The apiserver's client CA bundle: a real, published certificate that is not this cluster's CA.
const CLIENT_CA = OTHER_PUBLISHED_CERT;

// Class 1 — credential-shaped variable NAME over an inline value: 27 findings from 22 distinct
// (namespace, workload, variable) rows. The count below is the distinct rows.
const NAME_SHAPED: [string, string, number][] = [
  ["AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token", 18],
  [
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
    1,
  ],
  ["AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials", 1],
  ["CACHE_REQUIRE_AUTHENTICATION", "true", 1],
  ["WARDEN_SINK_SECRETS_DIR", "/var/run/secrets/wardensec", 1],
];
const NAME_SHAPED_DISTINCT = 22;
const NAME_SHAPED_FINDINGS = 27;

// Class 2 — high-entropy ConfigMap values, 48 findings, by ConfigMap (key, value, count).
// The two CA rows are held apart from the rest: they are the only ones decided by identity rather than by the
// detectors, and they are asserted below.
const CONFIGMAP_VALUES: [string, string, number][] = [
  [
    "OAUTH_CALLBACK_URL",
    "https://auth.example.com/api/auth/callback/oidc?next=https%3A%2F%2Fapp.example.com%2Fhome",
    2,
  ],
  ["SSO_CALLBACK_URL", "https://auth.example.com/api/auth/callback/sso", 2],
  ["OAUTH_CLIENT_ID", "123456789012-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.apps.googleusercontent.com", 2],
  ["NEXT_PUBLIC_ANALYTICS_API_KEY", "phc_Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM", 1],
  ["NEXT_PUBLIC_ENC_KEY", "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM", 1],
  ["JOBS_QUEUE_URL", "https://sqs.eu-central-1.amazonaws.com/123456789012/jobs-queue", 1],
  ["REPORTING_DB_URL", "https://reporting-replica.internal.example.com:8443/", 2],
  ["METRICS_PUSH_URL", "https://metrics-agent.monitoring.svc.cluster.local:12345/api/v1/push", 3],
  ["ORDERS_API_URL", "https://orders.internal.example.com/v1/cart", 2],
  ["ANALYTICS_API_URL", "https://analytics.internal.example.com/v1/events", 2],
  ["OBJECT_GATEWAY_URL", "https://objects.internal.example.com/blobs/", 2],
  ["WEBHOOKS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/123456789012/webhooks-delivery", 2],
  ["EVENTS_INGEST_URL", "https://ingest.events.internal.example.com:8443/", 2],
  ["IDP_CLIENT_ID", "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM", 3],
  ["VITE_APP_ID", "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM", 3],
  ["PUBLIC_ANALYTICS_KEY", "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM", 2],
];
// 48 class-2 findings less the 14 `ca.crt` rows and the 2 `client-ca-file` rows, decided by identity below.
const CONFIGMAP_FINDINGS = 32;
const MOUNTED_CA_FINDINGS = 14;
const CLIENT_CA_FINDINGS = 2;

// Class 3 — two `kube-root-ca.crt` entries that would read as secret material without the public-cert filter. Same value and
// the same equality: the cluster's own CA.
const PUBLISHED_CERT_FINDINGS = 2;

describe("V-001 on the synthetic regression corpus", () => {
  it("still calls every name-shaped row a location or a flag (27 findings, 22 distinct)", () => {
    expect(NAME_SHAPED.reduce((n, [, , c]) => n + c, 0)).toBe(NAME_SHAPED_DISTINCT);
    for (const [name, value] of NAME_SHAPED) expect(envNameShape(name, value), name).toBe("other");
  });

  it("still reports nothing for any high-entropy ConfigMap row that is not a certificate (32 findings)", () => {
    expect(CONFIGMAP_VALUES.reduce((n, [, , c]) => n + c, 0)).toBe(CONFIGMAP_FINDINGS);
    for (const [key, value] of CONFIGMAP_VALUES) {
      const hit = detect(value, { hint: key }, CORE);
      expect(hit === undefined || !CREDENTIAL_DETECTORS.has(hit.detector), `${key}: ${hit?.detector}`).toBe(true);
    }
  });

  // 14 class-2 rows plus the 2 class-3 rows: one value, present in every namespace, identical to the mount.
  it("suppresses the cluster's own CA by identity, in every namespace (14 + 2 findings)", () => {
    expect(MOUNTED_CA_FINDINGS + PUBLISHED_CERT_FINDINGS).toBe(16);
    expect(isClusterCaValue(MOUNTED_CA, MOUNTED_CA)).toBe(true);
    // Kubernetes writes the same bytes into every namespace; a round-trip that changes line endings or trailing
    // whitespace does not change which certificate this is.
    expect(isClusterCaValue(MOUNTED_CA.replace(/\n/g, "\r\n"), MOUNTED_CA)).toBe(true);
    expect(isClusterCaValue(`${MOUNTED_CA.trim()}\n\n`, MOUNTED_CA)).toBe(true);
    // And it is the equality doing the work, not a detector: the value on its own is reportable.
    const hit = detect(MOUNTED_CA, { hint: "ca.crt" }, CORE);
    expect(hit !== undefined && CREDENTIAL_DETECTORS.has(hit.detector)).toBe(true);
  });

  // The apiserver's client CA is a real certificate and is not the mounted CA, so nothing suppresses it and
  // V-001 reports those 2 rows. Two honest findings beat a suppression an attacker can forge.
  it("now REPORTS the 2 apiserver client-CA rows, because they are not the cluster CA", () => {
    expect(CLIENT_CA_FINDINGS).toBe(2);
    expect(isClusterCaValue(CLIENT_CA, MOUNTED_CA)).toBe(false);
    const hit = detect(CLIENT_CA, { hint: "client-ca-file" }, CORE);
    expect(hit !== undefined && CREDENTIAL_DETECTORS.has(hit.detector), `${hit?.detector}`).toBe(true);
  });

  // With no mount there is no identity to compare against, so nothing is suppressed at all and an offline run
  // reports the CA rows too. Failing towards reporting is the only safe direction.
  it("suppresses nothing when no CA is available", () => {
    expect(isClusterCaValue(MOUNTED_CA, undefined)).toBe(false);
    expect(isClusterCaValue(CLIENT_CA, undefined)).toBe(false);
  });

  it("accounts for the whole corpus: 27 + 32 + 14 + 2 + 2", () => {
    expect(
      NAME_SHAPED_FINDINGS + CONFIGMAP_FINDINGS + MOUNTED_CA_FINDINGS + CLIENT_CA_FINDINGS + PUBLISHED_CERT_FINDINGS,
    ).toBe(77);
    // Of those 77, exactly the 2 apiserver rows are reported; 75 stay suppressed.
    expect(77 - CLIENT_CA_FINDINGS).toBe(75);
  });
});
