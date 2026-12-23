// Parameter wiring between wardensec-base, wardensec-base-sign-in, wardensec-boundaries and wardensec-gate.

export function signInParamsOf(
  id: string,
  baseParams: Readonly<Record<string, string>>,
  baseOutputs: Readonly<Record<string, string>>,
): { readonly parameters: Record<string, string>; readonly walkSources: Record<string, string> } {
  const parameters: Record<string, string> = {
    InstallId: id,
    LedgerKeyArn: baseOutputs.LedgerKeyArn ?? "",
    ConsoleHostname: baseParams.ConsoleHostname ?? "",
    EdgeUserPoolId: baseOutputs.EdgeUserPoolId ?? "",
    EdgeClientId: baseOutputs.EdgeClientId ?? "",
    EdgeDomain: baseOutputs.EdgeDomain ?? "",
    OperatorRoles: baseParams.OperatorRoles ?? "existing",
    AuditorIamUser: baseParams.InstallerTrust === "iam-user-mfa" ? (baseParams.InstallerPrincipals ?? "") : "",
    OperatorPermissionSets: baseParams.OperatorPermissionSets ?? "",
  };
  const walkSources: Record<string, string> = {
    LedgerKeyArn: parameters.LedgerKeyArn ?? "",
    ConsoleHostname: parameters.ConsoleHostname ?? "",
    EdgeUserPoolId: parameters.EdgeUserPoolId ?? "",
    EdgeClientId: parameters.EdgeClientId ?? "",
    EdgeDomain: parameters.EdgeDomain ?? "",
    OperatorRoles: parameters.OperatorRoles ?? "existing",
    AuditorIamUser: parameters.AuditorIamUser ?? "",
    OperatorPermissionSets: parameters.OperatorPermissionSets ?? "",
  };
  return { parameters, walkSources };
}

export function boundaryParamsOf(opts: {
  readonly id: string;
  readonly account: string;
  readonly hosting: string;
  readonly generation: string;
  readonly acl: string;
  readonly logsKeyArn: string;
  readonly chosen: Readonly<Record<string, string>>;
  readonly baseParams: Readonly<Record<string, string>>;
  readonly baseOutputs: Readonly<Record<string, string>>;
}): { readonly parameters: Record<string, string>; readonly walkSources: Record<string, string> } {
  const trail =
    opts.baseParams.ApprovedTrailLogGroupArn?.split(":log-group:")[1]?.split(":")[0] ?? "aws/wardensec-no-trail";
  const shared: Record<string, string> = {
    OwnVpcId: opts.hosting === "ecs" ? (opts.baseOutputs.OwnVpcId ?? "") : "",
    ConsoleHostname: opts.baseParams.ConsoleHostname ?? "",
    SigningHostname: opts.baseParams.SigningHostname ?? "",
    EdgeWebAclArn: opts.acl,
    LogsKeyArn: opts.logsKeyArn,
    DefendProduct: opts.baseOutputs.DefendProduct ?? "watch",
    SbomKeyArn: opts.baseOutputs.SbomKeyArn ?? "",
    EdgeUserPoolId: opts.baseOutputs.EdgeUserPoolId ?? "",
    EdgeUserPoolArn: opts.baseOutputs.EdgeUserPoolArn ?? "",
    EdgeClientId: opts.baseOutputs.EdgeClientId ?? "",
    EdgeDomain: opts.baseOutputs.EdgeDomain ?? "",
    Hosting: opts.hosting,
    LedgerKeyArn: opts.baseOutputs.LedgerKeyArn ?? "",
    ReleaseBucket: `wardensec-release-${opts.account}-${opts.id}`,
    StateBucket: `wardensec-state-${opts.account}-${opts.id}`,
    AuthorityBucket: `wardensec-authority-${opts.account}-${opts.id}-g${opts.generation}`,
    LedgerLogGroup: `/wardensec/ledger/${opts.id}`,
    TrailLogGroupName: trail,
  };
  return {
    parameters: {
      ...opts.chosen,
      ...shared,
      OrgId: opts.chosen.OrgId ?? opts.baseParams.OrgId ?? "",
      InstallId: opts.id,
    },
    walkSources: {
      ...shared,
      Hosting: opts.baseParams.Hosting ?? "",
      ReleaseBucket: `wardensec-release-${opts.account}-${opts.baseParams.InstallId ?? ""}`,
      StateBucket: `wardensec-state-${opts.account}-${opts.baseParams.InstallId ?? ""}`,
      AuthorityBucket: `wardensec-authority-${opts.account}-${opts.baseParams.InstallId ?? ""}-g${opts.generation}`,
      LedgerLogGroup: `/wardensec/ledger/${opts.baseParams.InstallId ?? ""}`,
    },
  };
}
