// Two real, published X.509 certificates, and the armour an attacker writes for free.
//
// Nothing in the codebase parses either of them any more. `PUBLISHED_CERT` stands for the CA the kubelet
// mounts into every pod — the one value a ConfigMap entry may equal to be declined —
// and `OTHER_PUBLISHED_CERT` stands for a genuine certificate that is NOT that CA, such as the apiserver's
// client CA bundle: honest to report, because identity is the whole of the test.

export const PUBLISHED_CERT: string = `${[
  "-----BEGIN CERTIFICATE-----",
  "MIIBtjCCAVugAwIBAgITBmyf1XSXNmY/Owua2eiedgPySjAKBggqhkjOPQQDAjA5MQswCQYD",
  "VQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6b24gUm9vdCBDQSAzMB4X",
  "DTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTELMAkGA1UEBhMCVVMxDzANBgNVBAoT",
  "BkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJvb3QgQ0EgMzBZMBMGByqGSM49AgEGCCqGSM49",
  "AwEHA0IABCmXp8ZBf8ANm+gBG1bG8lKlui2yEujSLtf6ycXYqm0fc4E7O5hrOXwzpcVOho6A",
  "F2hiRVd9RFgdszflZwjrZt6jQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGG",
  "MB0GA1UdDgQWBBSrttvXBp43rDCGB5Fwx5zEGbF4wDAKBggqhkjOPQQDAgNJADBGAiEA4IWS",
  "oxe3jfkrBqWTrBqYaGFy+uGh0PsceGCmQ5nFuMQCIQCcAu/xlJyzlvnrxir4tiz+OpAUFteM",
  "YyRIHN8wfdVoOw==",
  "-----END CERTIFICATE-----",
].join("\n")}\n`;

// A real, published certificate that is not the cluster CA: AffirmTrust Premium ECC, as Node ships it in
// `tls.rootCertificates`. The estate's 2 `extension-apiserver-authentication` rows are this shape.
export const OTHER_PUBLISHED_CERT: string = `${[
  "-----BEGIN CERTIFICATE-----",
  "MIIB/jCCAYWgAwIBAgIIdJclisc/elQwCgYIKoZIzj0EAwMwRTELMAkGA1UEBhMCVVMxFDAS",
  "BgNVBAoMC0FmZmlybVRydXN0MSAwHgYDVQQDDBdBZmZpcm1UcnVzdCBQcmVtaXVtIEVDQzAe",
  "Fw0xMDAxMjkxNDIwMjRaFw00MDEyMzExNDIwMjRaMEUxCzAJBgNVBAYTAlVTMRQwEgYDVQQK",
  "DAtBZmZpcm1UcnVzdDEgMB4GA1UEAwwXQWZmaXJtVHJ1c3QgUHJlbWl1bSBFQ0MwdjAQBgcq",
  "hkjOPQIBBgUrgQQAIgNiAAQNMF4bFZ0D0KF5Nbc6PJJ6yhUczWLznCZcBz3lVPqj1swS6vQU",
  "X+iOGasvLkjmrBhDeKzQN8O9ss0s5kfiGuZjuD0uL3jET9v0D6RoTFVya5UdThhClXjMNzyR",
  "4ptlKymjQjBAMB0GA1UdDgQWBBSaryl6wBE1NSZRMADDav5A1a7WPDAPBgNVHRMBAf8EBTAD",
  "AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAwNnADBkAjAXCfOHiFBar8jAQr9HX/Vs",
  "aobgxCd05DhT1wV/GzTjxi+zygk8N53X57hG8f2h4nECMEJZh0PUUd+60wkyWs6Iflc9nF9C",
  "a/UHLbXwgpP5WW+uZPpY5Yse42O+tYHNbwKMeQ==",
  "-----END CERTIFICATE-----",
].join("\n")}\n`;

// Armour with an attacker-chosen body: a credential wrapped in `-----BEGIN CERTIFICATE-----`. Nothing decides
// anything by looking at it; it is here to prove that every shape of it is reported.
export function forgedArmour(body: string): string {
  return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}

// The forgery that defeated the last tag-shape check ever shipped here, kept as data now that nothing parses: an outer
// SEQUENCE consuming the body exactly, holding a SEQUENCE whose CONTENT is the attacker's payload, an empty
// SEQUENCE and a BIT STRING. It satisfied every tag-shape check ever shipped here and is not a certificate by
// any reading of RFC 5280. Definite short-form lengths only, which is all the payload sizes here need.
export function derShapedArmour(payload: string): string {
  const seq = (tag: number, content: Buffer): Buffer => Buffer.concat([Buffer.from([tag, content.length]), content]);
  const tbs = seq(0x30, Buffer.from(payload, "utf8"));
  const algorithm = seq(0x30, Buffer.alloc(0));
  const signature = seq(0x03, Buffer.alloc(8));
  const outer = seq(0x30, Buffer.concat([tbs, algorithm, signature]));
  return forgedArmour(outer.toString("base64"));
}
