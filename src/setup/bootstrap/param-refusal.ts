import { networkCapacity, networkSlots } from "../../install/approved-network.js";
import {
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  isGateZipVersion,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { RELEASE_PARAMETERS } from "../../install/release-parameters.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { BootstrapStack } from "./door.js";
import {
  type BootstrapInput,
  type BootstrapResult,
  DEPLOY_ROLE,
  deployKeys,
  GATE_TEMPLATE,
  GATE_ZIP,
  INSTALL_ID,
  refused,
} from "./index.js";

// The administrator inputs a bootstrap step refuses before it reads or writes anything.

export function paramRefusal(
  stack: BootstrapStack,
  release: VerifiedRelease,
  p: BootstrapInput,
): BootstrapResult | null {
  if (stack === SIGN_IN_STACK) {
    const pms = p.parameters;
    return p.roleArn === undefined &&
      INSTALL_ID.test(pms.InstallId ?? "") &&
      pms.EdgeDomain === `wardensec-edge-${pms.InstallId}` &&
      pms.EdgeUserPoolId &&
      pms.EdgeClientId &&
      pms.ConsoleHostname
      ? null
      : refused(
          raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
          "The administrator must create the sign-in firewall using the approved pool and client.",
        );
  }
  if (stack === BOUNDARIES_STACK) {
    if (
      p.roleArn !== undefined ||
      !INSTALL_ID.test(p.parameters.InstallId ?? "") ||
      !/^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/.test(p.parameters.LedgerKeyArn ?? "")
    ) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        "The administrator must create the boundaries using the base ledger key and install ID.",
      );
    }
    return null;
  }
  if (stack === BASE_DEPLOY_STACK) {
    const keys = Object.keys(p.parameters).sort();
    if (
      keys.join(",") !== [...deployKeys(p.parameters)].sort().join(",") ||
      !INSTALL_ID.test(p.parameters.InstallId ?? "") ||
      (p.parameters.Hosting === "ecs"
        ? !/^vpc-[0-9a-f]{8,17}$/.test(p.parameters.OwnVpcId ?? "")
        : p.parameters.OwnVpcId !== "")
    ) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `${stack} requires the administrator base's install, hosting, VPC and node role values`,
      );
    }
    if (p.parameters.Hosting === "eks") {
      const limits = networkCapacity(p.template);
      if (limits) {
        const v = p.parameters;
        if (
          !/^vpc-[0-9a-f]{8,17}$/.test(v.ApprovedEksVpcId ?? "") ||
          !/^sg-[0-9a-f]{8,17}$/.test(v.ApprovedEksSecurityGroupId ?? "") ||
          networkSlots.some((key, i) => {
            const raw = v[key];
            if (raw === undefined || raw.length > 4096) return true;
            const ids = raw ? raw.split(",") : [];
            return (
              ids.some(
                (id) =>
                  !/^arn:aws:ec2:[a-z0-9-]+:[0-9]{12}:(?:subnet\/subnet-|route-table\/rtb-)[a-f0-9]{8,17}$/.test(id),
              ) || ids.reduce((n, id) => n + id.length + 3, 0) > (limits[i] ?? 0)
            );
          })
        )
          return refused(
            raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
            "The shared EKS network must fit the signed deployment policies and identify exact resources.",
          );
      }
    }
    if (p.roleArn !== undefined) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `${stack} is created under the administrator's own session`,
      );
    }
    return null;
  }
  if (stack === STACK_NAMES.base) {
    if (p.roleArn !== undefined) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        "the base is created under the administrator's own session",
      );
    }
    if ((p.parameters.PublicZoneName ?? "").trim() !== "" && (p.parameters.ExistingPublicZoneId ?? "").trim() !== "") {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        "The administrator base cannot set both PublicZoneName and ExistingPublicZoneId.",
      );
    }
    return null;
  }
  const zip = release.text.files.find((f) => f.name === GATE_ZIP);
  const gateZip = p.parameters.GateZipSha256;
  if (zip === undefined || gateZip === undefined || zip.sha256 !== gateZip) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "GateZipSha256 is not the release's gate zip",
    );
  }
  if (stack === RELEASE_FOUNDATION_STACK) {
    const { InstallId, ReleaseCustodyStage, SetupCustodianArn, GateTemplateSha256 } = p.parameters;
    if (
      p.roleArn === undefined &&
      Object.keys(p.parameters).length === 5 &&
      INSTALL_ID.test(InstallId ?? "") &&
      ReleaseCustodyStage === "admit" &&
      /^arn:aws:iam::[0-9]{12}:(?:role|user)\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(SetupCustodianArn ?? "") &&
      release.text.files.find(({ name }) => name === GATE_TEMPLATE)?.sha256 === GateTemplateSha256
    )
      return null;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "The release foundation requires the administrator's exact custody and verified gate files.",
    );
  }
  if (p.roleArn === undefined || !DEPLOY_ROLE.test(p.roleArn)) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      `${stack} is created under the base's Wardensec-Deploy role only`,
    );
  }
  if (stack === RELEASE_STACK) {
    const keys = Object.keys(p.parameters).sort();
    const suffix = p.parameters.DeployRoleSuffix;
    const expected = suffix === "V2" ? [...RELEASE_PARAMETERS, "DeployRoleSuffix"].sort() : RELEASE_PARAMETERS;
    if (
      keys.join(",") !== expected.join(",") ||
      !INSTALL_ID.test(p.parameters.InstallId ?? "") ||
      (suffix === "V2") !== p.roleArn.endsWith("Wardensec-DeployV2")
    ) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `${stack} takes the base's InstallId and NodeRoleArn, the bootstrap, the install service's two hashes and Retiring, and nothing else`,
      );
    }
    if (p.parameters.Retiring !== "no") {
      return refused(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), `${stack} is created with Retiring no`);
    }
    const want = release.text.files.find((f) => f.name === GATE_TEMPLATE)?.sha256;
    if (want === undefined || p.parameters.GateTemplateSha256 !== want) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `GateTemplateSha256 is not the release's ${GATE_TEMPLATE}`,
      );
    }
    return null;
  }
  if (p.parameters.GateZipKey !== "stock") {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "the first gate runs the loaded zip: GateZipKey must be load",
    );
  }
  if (!isGateZipVersion(p.parameters.GateZipVersion)) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "GateZipVersion is not the version the put returned",
    );
  }
  return null;
}
