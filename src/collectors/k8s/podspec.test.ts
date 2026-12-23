import { describe, expect, it } from "vitest";
import { keyedHash } from "../../fieldpolicy/index.js";
import { KEY, PLANTED, plantedPod, policy } from "./__fixtures__/cluster.js";
import { envNameShape, imageFacts, nameShape, PodSpec, reducePodSpec, sensitiveHostPath } from "./podspec.js";

describe("reducePodSpec", () => {
  it("turns three planted inline secrets into exactly three {detector, hmac} and leaks no raw byte", () => {
    const spec = PodSpec.parse(plantedPod().spec);
    const r = reducePodSpec(spec, policy(), "material.spec");
    expect(Object.keys(r.fingerprints)).toEqual([
      "material.spec.containers[0].env[0].value",
      "material.spec.containers[0].env[1].value",
      "material.spec.containers[0].env[2].value",
    ]);
    expect(r.fingerprints["material.spec.containers[0].env[0].value"]).toEqual({
      detector: "aws_access_key_id",
      hmac: keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID),
    });
    expect(r.fingerprints["material.spec.containers[0].env[1].value"]).toEqual({
      detector: "aws_secret_key",
      hmac: keyedHash(KEY, PLANTED.AWS_SECRET_ACCESS_KEY),
    });
    expect(r.fingerprints["material.spec.containers[0].env[2].value"]).toEqual({
      detector: "url_userinfo",
      hmac: keyedHash(KEY, PLANTED.DATABASE_URL),
    });
    const serialised = JSON.stringify(r);
    for (const raw of Object.values(PLANTED)) expect(serialised).not.toContain(raw);
    expect(serialised).not.toContain("s3cr3t");
    expect(serialised).not.toContain('"info"');
    expect(serialised).not.toContain('"8080"');
    expect(r.material.fingerprint_count).toBe(3);
  });

  it("records env sources, name shapes and envFrom kinds as trusted facts with names untrusted", () => {
    const r = reducePodSpec(PodSpec.parse(plantedPod().spec), policy(), "material.spec");
    const c = (r.material.containers as Record<string, unknown>[])[0] as Record<string, unknown>;
    expect(c.env).toEqual([
      { source: "value", name_shape: "credential", inline: true },
      { source: "value", name_shape: "credential", inline: true },
      { source: "value", name_shape: "other", inline: true },
      { source: "value", name_shape: "other", inline: true },
      { source: "value", name_shape: "other", inline: true },
      { source: "secretKeyRef", name_shape: "credential", inline: false },
      { source: "fieldRef", name_shape: "other", inline: false },
    ]);
    expect(c.env_from).toEqual([
      { kind: "secretRef", optional: false },
      { kind: "configMapRef", optional: true },
    ]);
    expect(c).toMatchObject({
      env_inline_count: 5,
      env_from_secret_count: 1,
      privileged: false,
      allow_privilege_escalation: false,
      caps_drop_all: true,
    });
    expect(r.untrusted["material.spec.containers[0].env[0].name"]).toBe("AWS_ACCESS_KEY_ID");
    expect(r.untrusted["material.spec.containers[0].env[5].ref"]).toBe("api-secrets");
    expect(r.untrusted["material.spec.containers[0].env_from[0].name"]).toBe("shared-secrets");
    expect(r.untrusted["material.spec.containers[0].image"]).toBe("registry.example/api:1.2.3");
    expect(r.untrusted["material.spec.service_account"]).toBe("api");
    expect(r.untrusted["material.spec.volumes[0].secret_name"]).toBe("api-secrets");
    expect(r.material).toMatchObject({
      service_account_default: false,
      automount_sa_token: null,
      host_network: false,
      volumes: { secret: 1, config_map: 0, host_path: 0, projected_sa_token: 0, other: 0 },
    });
  });

  it("scans command and args for embedded credentials and flags host access", () => {
    const spec = PodSpec.parse({
      hostNetwork: true,
      hostPID: true,
      containers: [
        {
          name: "agent",
          image: "img",
          command: ["/bin/agent"],
          args: ["--token=ghp_abcdefghijklmnopqrstuvwxyz0123456789", "--verbose"],
          securityContext: { privileged: true, runAsUser: 0 },
        },
      ],
      initContainers: [{ name: "init", image: "init", env: [{ name: "PLAIN", value: "1" }] }],
      volumes: [
        { name: "host", hostPath: { path: "/var/run/docker.sock" } },
        { name: "tok", projected: { sources: [{ serviceAccountToken: { path: "token" } }] } },
      ],
    });
    const r = reducePodSpec(spec, policy(), "material.template");
    expect(r.fingerprints["material.template.containers[0].args"]?.detector).toBe("github_token");
    expect(JSON.stringify(r)).not.toContain("ghp_");
    const c = (r.material.containers as Record<string, unknown>[])[0] as Record<string, unknown>;
    expect(c).toMatchObject({ privileged: true, run_as_root: true });
    expect(r.material).toMatchObject({
      host_network: true,
      host_pid: true,
      service_account_default: true,
      volumes: { secret: 0, config_map: 0, host_path: 1, host_path_sensitive: 1, projected_sa_token: 1, other: 0 },
    });
    expect((r.material.init_containers as unknown[]).length).toBe(1);
    expect(r.untrusted["material.template.volumes[0].host_path"]).toBe("/var/run/docker.sock");
  });

  it("judges each hostPath against the sensitive list and ships only the verdict", () => {
    const sensitive = [
      "/",
      "//",
      "/etc",
      "/etc/kubernetes/pki",
      "/var/run/docker.sock",
      "/run/containerd/containerd.sock",
      "/var/lib/kubelet/pods",
      "/proc/1/root",
      "/var/log/",
      "/data/../etc",
      "relative/path",
      "/data/./x",
      "/var",
      "/var/lib",
      "/var/lib/",
      "/opt",
    ];
    const harmless = ["/data", "/mnt/disk1", "/var/lib/app", "/opt/tool", "/etcetera", "/var/logs", "/srv/cache/etc"];
    for (const p of sensitive) expect(sensitiveHostPath(p), p).toBe(true);
    for (const p of harmless) expect(sensitiveHostPath(p), p).toBe(false);
    const spec = PodSpec.parse({
      containers: [{ name: "c", image: "i" }],
      volumes: [
        { name: "a", hostPath: { path: "/data" } },
        { name: "b", hostPath: { path: "/var/run/docker.sock" } },
        { name: "c", hostPath: { path: "/etc/../etc" } },
        { name: "d", hostPath: {} },
      ],
    });
    const r = reducePodSpec(spec, policy(), "material.spec");
    expect(r.material).toMatchObject({ volumes: { host_path: 4, host_path_sensitive: 2 } });
    expect(JSON.stringify(r.material)).not.toContain("docker.sock");
  });

  it("classifies credential-shaped env names by a fixed regex", () => {
    expect(nameShape("AWS_SECRET_ACCESS_KEY")).toBe("credential");
    expect(nameShape("DB_PASSWORD")).toBe("credential");
    expect(nameShape("GITHUB_TOKEN")).toBe("credential");
    expect(nameShape("LOG_LEVEL")).toBe("other");
    expect(nameShape("PORT")).toBe("other");
  });

  // The shapes a location-or-flag value takes in practice: an IRSA token path, a Pod Identity token path, the
  // credentials URI, a boolean flag, a secrets dir, a duration, a relative path, and "n/a".
  it("does not call a location or a flag a credential, whatever the name says", () => {
    const cases: [string, string | undefined][] = [
      ["AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"],
      [
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
      ],
      ["AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials"],
      ["BROKER_REQUIRE_SASL_AUTHENTICATION", "true"],
      ["WARDEN_SINK_SECRETS_DIR", "/var/run/wardensec/sink-secrets"],
      ["TOKEN_REFRESH_SECONDS", "900"],
      ["API_TOKEN", "./relative/path/token"],
      ["API_TOKEN", "n/a"],
    ];
    for (const [name, value] of cases) expect(envNameShape(name, value), name).toBe("other");
  });

  // A URI suppressed the name-based clause whatever it carried, so `API_TOKEN=https://api.example/?token=hunter2`
  // reported nothing: too short for high_entropy, no userinfo, no X-Amz- parameter. Only a bare endpoint is a
  // location now.
  it("keeps a credential-shaped name over a URI that carries credential-shaped material", () => {
    expect(envNameShape("API_TOKEN", "https://api.example/?token=hunter2")).toBe("credential");
    expect(envNameShape("API_TOKEN", "https://user:hunter2@api.example/v1")).toBe("credential");
    expect(envNameShape("API_TOKEN", "https://api.example/v1#access_token=hunter2")).toBe("credential");
    // A bare endpoint is still a location, and it is the commonest false-positive shape.
    expect(envNameShape("API_TOKEN", "http://169.254.170.23/v1/credentials")).toBe("other");
    expect(envNameShape("AUTH_SERVICE", "https://auth.internal.example:8443/")).toBe("other");
  });

  // The `?`/`#`/`@` check was lexical, so `%3F`, `%23` and a matrix parameter all read as a bare endpoint, and
  // the path — where a Teams webhook keeps its entire secret — was never looked at. `new URL` decides now.
  it("reads the URL's structure, not its text: an encoded separator, a matrix parameter and an opaque path", () => {
    for (const value of [
      "https://api.example/v1/hunter2hunter2hunter",
      "https://outlook.office.com/webhook/a1b2c3d4-e5f6/IncomingWebhook/9f8e7d6c5b4a3210/1a2b3c4d",
      "https://api.example/%3Ftoken=hunter2hunter2",
      "https://api.example/%23hunter2hunter2secret",
      "https://api.example/v1;token=hunter2hunter2",
      "https://api.example/v1/x?token=hunter2",
      "http://[not a url",
    ])
      expect(envNameShape("API_TOKEN", value), value).toBe("credential");
    // Short, dotted or hyphen-dated path segments are still a location, including the regression-corpus row.
    for (const value of [
      "http://169.254.170.23/v1/credentials",
      "https://sts.us-east-1.amazonaws.com/",
      "https://auth.internal.example:8443/oauth2/token",
    ])
      expect(envNameShape("API_TOKEN", value), value).toBe("other");
  });

  // A secret's name is a location: the pod reads the value from Secrets Manager at start, and the manifest
  // carries only where.
  it("reads a Secrets Manager or SSM name or ARN as a location, and a token behind a slash as a credential", () => {
    for (const value of [
      "prod/app/model-key",
      "prod/app/model-key-staging",
      "prod/db/password",
      "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf",
      "arn:aws:ssm:us-east-1:123456789012:parameter/prod/db/password",
      "arn:aws-cn:ssm:cn-north-1::parameter/shared",
    ])
      expect(envNameShape("APP_SECRET_MODEL_KEY", value), value).toBe("other");
    for (const value of [
      // A live token behind a prefix: the segment reads as a credential on its own.
      "prod/Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM",
      // Base64's own characters are outside the name grammar, so a secret that carries a slash keeps its shape.
      "Zq8v/K2pL9xR4tY7uW1eA3sD6fG0hJ5kM+bN3cV6xZ1qW8eR4t=",
      "ab+c/d=ef",
      // One segment is a word, not a name.
      "model-key",
      // A trailing or leading slash is not a name Secrets Manager returns.
      "wardensec/sink/",
    ])
      expect(envNameShape("APP_SECRET_MODEL_KEY", value), value).toBe("credential");
  });

  // The widest suppression in this file: `_PATH`/`_FILE`/`_DIR`/`_URL`… short-circuited on the NAME, before the
  // value was looked at, so anyone who could name their own variable could silence the clause outright.
  it("requires a locator-suffixed name to carry a locator-shaped value", () => {
    expect(envNameShape("GITHUB_TOKEN_PATH", "hunter2hunter2hunter2hunter")).toBe("credential");
    expect(envNameShape("DB_PASSWORD_FILE", "correct horse battery")).toBe("credential");
    expect(envNameShape("API_KEY_URL", "s3cr3t-Passw0rd-9f2x")).toBe("credential");
    // The real locator-suffixed names all carry a path, a bare endpoint or a flag, so requiring the value does
    // not regress them.
    expect(envNameShape("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token")).toBe(
      "other",
    );
    expect(envNameShape("WARDEN_SINK_SECRETS_DIR", "/var/run/secrets/wardensec")).toBe("other");
    expect(envNameShape("BROKER_REQUIRE_SASL_AUTHENTICATION", "true")).toBe("other");
  });

  // A minimum-length clause buys nothing — every real false positive is already a path, a URI or a flag — and
  // an 8-11 character password is below high_entropy's 20-character floor, so nothing else would catch it.
  it("calls a short inline password a credential, and a one-segment value is not a path", () => {
    expect(envNameShape("DB_PASSWORD", "hunter2hunt")).toBe("credential");
    expect(envNameShape("API_TOKEN", "s3cr3t8x")).toBe("credential");
    expect(envNameShape("API_TOKEN", "/9jQk2vR8s")).toBe("credential");
    expect(envNameShape("SECRETS_DIR", "/var/run/wardensec")).toBe("other");
  });

  // A benign fingerprint never silences V-001's name-only clause, so the value clause has to say what a
  // bare address is: a location. Guarding against benign-match masking is the second half —
  // one character of anything else and the value stops being an address.
  it("calls a value that is nothing but an address a location, and a value that merely contains one a credential", () => {
    for (const value of ["10.0.0.1", "fd00:ec2::23", "ops@example.com", "+1 555 123 4567"])
      expect(envNameShape("REDIS_AUTH_HOST", value), value).toBe("other");
    for (const value of [
      "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM 10.0.0.1",
      "10.0.0.1 Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM",
      "hunter2hunt ops@example.com",
      "ops@example.com hunter2hunt",
    ])
      expect(envNameShape("API_TOKEN", value), value).toBe("credential");
  });

  it("still calls a credible inline credential a credential, inline or by reference", () => {
    expect(envNameShape("API_TOKEN", "s3cr3t-Passw0rd-9f2x")).toBe("credential");
    expect(envNameShape("DB_PASSWORD", "hunter2-hunter2-hunter2")).toBe("credential");
    // A valueFrom reference has no value; the name is all there is and V-001 never fires on it alone.
    expect(envNameShape("API_TOKEN", undefined)).toBe("credential");
  });

  it("keeps a credential-shaped name off a located value in the reduction", () => {
    const spec = PodSpec.parse({
      containers: [
        {
          name: "app",
          image: "img",
          env: [
            { name: "AWS_WEB_IDENTITY_TOKEN_FILE", value: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token" },
            { name: "API_TOKEN", value: "s3cr3t-Passw0rd-9f2x" },
          ],
        },
      ],
    });
    const r = reducePodSpec(spec, policy(), "material.spec");
    const c = (r.material.containers as Record<string, unknown>[])[0] as Record<string, unknown>;
    expect(c.env).toEqual([
      { source: "value", name_shape: "other", inline: true },
      { source: "value", name_shape: "credential", inline: true },
    ]);
  });
});

describe("imageFacts (V-023)", () => {
  const h = (v: string) => `h(${v})`;
  it("keys the registry host as the runtime reads it, names an ECR account, and says whether it is digest-pinned", () => {
    const pin = `@sha256:${"c".repeat(64)}`;
    expect(imageFacts("nginx:1.27", h)).toEqual({
      image_registry_h: "h(docker.io)",
      image_ecr_account: null,
      image_pinned: false,
    });
    expect(imageFacts("library/nginx", h).image_registry_h).toBe("h(docker.io)");
    expect(imageFacts("localhost/app:dev", h).image_registry_h).toBe("h(localhost)");
    expect(imageFacts("Registry.Example:5000/team/app:1", h).image_registry_h).toBe("h(registry.example:5000)");
    expect(imageFacts(`123456789012.dkr.ecr.eu-west-1.amazonaws.com/app${pin}`, h)).toEqual({
      image_registry_h: "h(123456789012.dkr.ecr.eu-west-1.amazonaws.com)",
      image_ecr_account: "123456789012",
      image_pinned: true,
    });
    // A tag beside a digest is still pinned; a truncated digest is not.
    expect(imageFacts(`ghcr.io/x/y:1${pin}`, h).image_pinned).toBe(true);
    expect(imageFacts("ghcr.io/x/y@sha256:abc", h).image_pinned).toBe(false);
    // A look-alike host is not an ECR registry.
    expect(imageFacts("123456789012.dkr.ecr.eu-west-1.amazonaws.com.evil.example/app", h).image_ecr_account).toBeNull();
  });
});
