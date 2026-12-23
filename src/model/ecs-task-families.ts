/** The task definitions the ECS template registers, by logical id, with the one family each registers under. */
export const ECS_TASK_FAMILIES: Readonly<Record<string, string>> = Object.freeze({
  ConsoleTaskDefinition: "wardensec-console",
  ScannerTaskDefinition: "wardensec-scanner",
  EgressTaskDefinition: "wardensec-egress",
  PreviewTaskDefinition: "wardensec-preview",
  LaneTaskDefinition: "wardensec-lane",
});
