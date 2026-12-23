// A Nitro Enclave parent keeps the metadata service reachable one hop further than a plain machine, on purpose: the
// enclave needs it (benign mechanic enclave-host-imds).
import { ACCOUNT, REGION } from "../estate.js";
import type { BenignGenerator } from "../play.js";

export const generator: BenignGenerator = {
  id: "enclave-host",
  mechanics: ["enclave-host-imds"],
  variants: [
    {
      id: "enclave-host.imdsv2-hop-2",
      what: "A signing host runs a Nitro Enclave, with IMDSv2 required and a hop limit of 2",
      act(e, at) {
        e.instances.push({
          InstanceId: "i-0selfplayenclave01",
          InstanceType: "m6i.xlarge",
          ImageId: "ami-0selfplay0000001",
          LaunchTime: new Date(at - 6 * 3600_000).toISOString(),
          State: { Code: 16, Name: "running" },
          PrivateIpAddress: "10.0.12.40",
          SubnetId: "subnet-0selfplay000001",
          VpcId: "vpc-0selfplay0000001",
          Placement: { AvailabilityZone: `${REGION}a` },
          IamInstanceProfile: {
            Arn: `arn:aws:iam::${ACCOUNT}:instance-profile/signer`,
            Id: "AIPASELFPLAYSIGNER01",
          },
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
      },
    },
  ],
};
