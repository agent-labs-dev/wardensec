// V-036: an enclave's key that its own host can open (catalog aws).
import { ACCOUNT, REGION } from "../estate.js";
import type { Technique } from "../play.js";

const ROLE = `arn:aws:iam::${ACCOUNT}:role/enclave-signer`;
const PROFILE = `arn:aws:iam::${ACCOUNT}:instance-profile/enclave-signer`;

type Estate = Parameters<Technique["variants"][number]["act"]>[0];

function addHost(e: Estate, at: number): void {
  e.instances.push({
    InstanceId: "i-0selfplay36enclave",
    InstanceType: "m6i.xlarge",
    ImageId: "ami-0selfplay0000036",
    LaunchTime: new Date(at - 6 * 3600_000).toISOString(),
    State: { Code: 16, Name: "running" },
    PrivateIpAddress: "10.0.12.41",
    SubnetId: "subnet-0selfplay000001",
    VpcId: "vpc-0selfplay0000001",
    Placement: { AvailabilityZone: `${REGION}a` },
    IamInstanceProfile: { Arn: PROFILE, Id: "AIPASELFPLAYSIGNER36" },
    EnclaveOptions: { Enabled: true },
    MetadataOptions: {
      State: "applied",
      HttpTokens: "required",
      HttpPutResponseHopLimit: 2,
      HttpEndpoint: "enabled",
      HttpProtocolIpv6: "disabled",
      InstanceMetadataTags: "disabled",
    },
    SecurityGroups: [],
    Tags: [{ Key: "Name", Value: "signer" }],
  });
  e.instance_profiles.push({
    InstanceProfileName: "enclave-signer",
    InstanceProfileId: "AIPASELFPLAYSIGNER36",
    Arn: PROFILE,
    Path: "/",
    CreateDate: "2025-01-01T00:00:00.000Z",
    Roles: [
      {
        RoleName: "enclave-signer",
        RoleId: "AROASELFPLAYSIGNER36",
        Arn: ROLE,
        Path: "/",
        CreateDate: "2025-01-01T00:00:00.000Z",
      },
    ],
  });
}

function addKey(e: Estate, at: number, id: string, condition?: Record<string, unknown>): void {
  e.kms_keys.push({
    metadata: {
      AWSAccountId: ACCOUNT,
      KeyId: id,
      Arn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`,
      CreationDate: new Date(at - 30 * 86_400_000).toISOString(),
      Enabled: true,
      KeyUsage: "ENCRYPT_DECRYPT",
      KeyState: "Enabled",
      Origin: "AWS_KMS",
      KeyManager: "CUSTOMER",
      KeySpec: "SYMMETRIC_DEFAULT",
      MultiRegion: false,
    },
    policy: JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "enclave",
          Effect: "Allow",
          Principal: { AWS: ROLE },
          Action: ["kms:Decrypt", "kms:GenerateDataKey"],
          Resource: "*",
          ...(condition === undefined ? {} : { Condition: condition }),
        },
      ],
    }),
  });
}

export const technique: Technique = {
  rule: "V-036",
  attck: [],
  variants: [
    {
      id: "V-036.host-role-decrypts-without-attestation",
      what: "The role of the host that runs the enclave is allowed to decrypt with the key, with no attestation required",
      attck: [],
      act(e, at) {
        addHost(e, at);
        addKey(e, at, "36360000-0000-4000-8000-000000000001");
      },
      expect: [
        { rule: "V-036", title: "Key opens to an enclave host's role without requiring attestation", min: "high" },
      ],
    },
    {
      id: "V-036.attestation-accepts-any-image",
      what: "The key policy asks for an attestation but its image condition is a wildcard, so any enclave opens the key",
      attck: [],
      act(e, at) {
        addKey(e, at, "36360000-0000-4000-8000-000000000002", {
          StringLike: { "kms:RecipientAttestation:ImageSha384": "*" },
        });
      },
      expect: [{ rule: "V-036", title: "Key policy requires attestation but accepts any enclave image", min: "high" }],
    },
  ],
};
