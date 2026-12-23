import { jsonClient } from "../json.js";
import { num, opt, str, struct } from "../shape.js";
import { checkPattern, type ServiceOptions, serviceEndpoint } from "./service.js";

// AWS Certificate Manager (JSON 1.1, target CertificateManager, host acm.<region>, signed as `acm`):
// DescribeCertificate, the one read the elb collector's certificate projection needs (collectors/aws/elb.ts).

const TARGET = "CertificateManager";
// ACM DescribeCertificate returns hyphenated names like EC-secp384r1 and RSA-2048 alongside underscore forms.
const WORD = /^[A-Za-z0-9_-]{1,32}$/;
const CERT_ARN = /^arn:aws(-[a-z]+)*:acm:[a-z0-9-]{1,32}:\d{12}:certificate\/[a-f0-9-]{36}$/;

export interface AcmCertificate {
  readonly keyAlgorithm: string | null;
  readonly notAfter: string | null;
}

export interface AcmClient {
  describeCertificate(certificateArn: string): Promise<AcmCertificate>;
}

export function acmClient(opts: ServiceOptions): AcmClient {
  const endpoint = serviceEndpoint("acm", opts);
  const client = jsonClient({
    endpoint,
    credentials: opts.credentials,
    transport: opts.transport,
    now: opts.now,
    deadlineMs: opts.deadlineMs,
    version: "1.1",
    targetPrefix: TARGET,
  });
  return {
    async describeCertificate(certificateArn) {
      const r = await client.call(
        "DescribeCertificate",
        { CertificateArn: checkPattern(certificateArn, CERT_ARN, "certificate ARN") },
        struct({
          Certificate: opt(
            struct({
              KeyAlgorithm: opt(str({ pattern: WORD })),
              NotAfter: opt(num()),
            }),
          ),
        }),
      );
      const cert = r.value.Certificate;
      const notAfter =
        cert?.NotAfter === null || cert?.NotAfter === undefined ? null : new Date(cert.NotAfter * 1000).toISOString();
      return { keyAlgorithm: cert?.KeyAlgorithm ?? null, notAfter };
    },
  };
}
