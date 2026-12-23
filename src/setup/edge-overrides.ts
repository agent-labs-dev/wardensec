import { supportsParameterValue } from "../install/parameter-changes.js";
import { EdgeSubnetCidrs, LbControllerServiceAccount } from "../model/config.js";
import { consoleHostnameFor, HOSTNAME_PATTERN, hostnameShapeIssues, signingHostnameFor } from "../model/hostnames.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { Email } from "../model/primitives.js";
import { formatSetupRefusal } from "./refusal.js";

// Only stack inputs copied into ValuesForRender can introduce an invalid render override.
export function edgeOverrideRefusal(
  typed: Readonly<Record<string, string>>,
  hosting: "eks" | "ecs",
  savedZone?: string,
): string | null {
  const invalid = (name: string, expected: string) => `--parameter ${name} needs ${expected}.`;
  const admissionRefusal = (detail: string) => formatSetupRefusal("CONSOLE_ADMISSION_INVALID", "PREFLIGHT", detail);
  if (typed.ConsoleIngressCidrs !== undefined) {
    if (hosting === "eks")
      return admissionRefusal("Set console admission on the administrator's load balancer security group on EKS.");
    if (!supportsParameterValue("edge", "ConsoleIngressCidrs", typed.ConsoleIngressCidrs))
      return admissionRefusal(
        invalid("ConsoleIngressCidrs", "one to four distinct IPv4 network ranges, comma separated"),
      );
  }
  if (
    typed.SignerIngressCidrs !== undefined &&
    !supportsParameterValue("edge", "SignerIngressCidrs", typed.SignerIngressCidrs)
  )
    return admissionRefusal(
      invalid(
        "SignerIngressCidrs",
        "up to three distinct restricted IPv4 network ranges, comma separated, or an empty value",
      ),
    );
  if (typed.ConsoleTargetNaming !== undefined)
    return "ConsoleTargetNaming comes from the install and cannot be overridden.";
  const controller = typed.ControllerServiceAccount;
  if (controller !== undefined) {
    if (hosting === "ecs" && controller !== "") return invalid("ControllerServiceAccount", "an empty value on ECS");
    if (hosting === "eks" && !LbControllerServiceAccount.safeParse(controller).success)
      return invalid("ControllerServiceAccount", "system:serviceaccount:<namespace>:<name> on EKS");
  }
  if (typed.InstallId !== undefined && !INSTALL_ID_PATTERN.test(typed.InstallId))
    return invalid("InstallId", "the eight-character install id from the base stack");
  if (typed.FirstOperatorEmail !== undefined && !Email.safeParse(typed.FirstOperatorEmail).success)
    return invalid("FirstOperatorEmail", "a lower-case email address");
  if (typed.EdgeSubnetCidrs !== undefined && !EdgeSubnetCidrs.safeParse(typed.EdgeSubnetCidrs.split(",")).success)
    return invalid("EdgeSubnetCidrs", "two valid, non-overlapping console subnet CIDRs");
  if (typed.ZoneNameServers !== undefined) {
    const names = typed.ZoneNameServers.split(",");
    if (names.length !== 4 || new Set(names).size !== 4 || names.some((ns) => !HOSTNAME_PATTERN.test(ns)))
      return invalid("ZoneNameServers", "four distinct DNS names");
  }
  const zone = typed.ZoneName ?? savedZone;
  if (
    zone !== undefined &&
    (typed.ZoneName !== undefined || typed.ConsoleHostname !== undefined || typed.SigningHostname !== undefined)
  ) {
    const consoleName = typed.ConsoleHostname ?? consoleHostnameFor(savedZone ?? zone);
    const signingName = typed.SigningHostname ?? signingHostnameFor(savedZone ?? zone);
    if (hostnameShapeIssues(consoleName, signingName, zone).length > 0) {
      const flags = ["ZoneName", "ConsoleHostname", "SigningHostname"].filter((name) => typed[name] !== undefined);
      return `${flags.map((name) => `--parameter ${name}`).join(" and ")} must give a valid zone with console.<zone> and sign.<zone>.`;
    }
  }
  return null;
}
