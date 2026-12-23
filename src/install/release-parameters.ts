export const RELEASE_PARAMETERS = [
  "BootstrapPrincipalArn",
  "GateTemplateSha256",
  "GateZipSha256",
  "InstallId",
  "NodeRoleArn",
  "Retiring",
] as const;

export const RETIRING_PARAMETERS = Object.freeze(
  Object.fromEntries(RELEASE_PARAMETERS.map((name) => [name, name === "Retiring" ? "yes" : "previous stack value"])),
);

export const SERIAL_RETIRING_PARAMETERS = Object.freeze({
  ...RETIRING_PARAMETERS,
  DeployRoleSuffix: "previous stack value",
});
