// Calls a gate role is deliberately refused; an entry that stops applying fails tools/gate-calls.test.ts.
export interface UngrantedCall {
  readonly role: string;
  readonly action: string;
  readonly reason: string;
  readonly refusal: string;
}

const ECS_ONLY =
  "the ECS readback (src/gate/ecs-runtime.ts) runs only on ECS hosting; the EKS gate renders no ECS grant, and tools/gate-ecs-grants.test.ts holds the ECS render to grant it";
const ECS_REFUSAL =
  "on EKS runtimeReadbackIssues (src/gate/head-wiring.ts) returns before any ECS read; a refused read would be caught and said as not read in the sweep's issues";

export const UNGRANTED: readonly UngrantedCall[] = Object.freeze([
  {
    role: "GateRole",
    action: "ecs:DescribeTaskDefinition",
    reason: ECS_ONLY,
    refusal: ECS_REFUSAL,
  },
  {
    role: "GateRole",
    action: "ecs:DescribeServices",
    reason: ECS_ONLY,
    refusal: ECS_REFUSAL,
  },
  {
    role: "GateRole",
    action: "ecs:ListTasks",
    reason: ECS_ONLY,
    refusal: ECS_REFUSAL,
  },
  {
    role: "GateRole",
    action: "ecs:DescribeTasks",
    reason: ECS_ONLY,
    refusal: ECS_REFUSAL,
  },
]);
