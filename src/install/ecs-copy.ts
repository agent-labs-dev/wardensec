// What the install checklist says about a Fargate install: the sentences of the three rows that read ECS. Each states
// what was seen and what to look at, in plain words; a row that could not read says so and never claims done.

const minutes = (ms: number): string =>
  `${Math.max(1, Math.round(ms / 60_000))} minute${Math.round(ms / 60_000) === 1 ? "" : "s"}`;

export const ECS_R9 = {
  networkLabel: "Network",
  clusterLabel: "Cluster",
  notReadHere: "Warden did not read ECS from here, so it cannot say whether the network and the cluster are ready.",
  notReadHereFix:
    "Run the checklist from `warden setup` on your own computer. The page on your console endpoint does not read ECS.",
  noStack: (stack: string) =>
    `There is no stack named ${stack} yet, so Warden's network and its ECS cluster have not been built.`,
  noStackFix: "Run step A05e.",
  building: (stack: string, status: string) => `${stack} is still being built or changed (${status}).`,
  buildingFix: "Nothing to do but wait. This row checks again by itself.",
  broken: (stack: string, status: string) =>
    `${stack} is in the state ${status}, which means its last change did not finish.`,
  brokenFix: (stack: string) =>
    `Open ${stack} in CloudFormation and read its events to see which resource failed. Fix that, then run step A05e again.`,
  noOutput: (stack: string, output: string) => `${stack} does not report ${output}, so the cluster cannot be found.`,
  unread: (why: string) => `Warden could not read the ECS cluster (${why}), so it does not claim anything.`,
  unreadFix: "This row checks again by itself. If it keeps saying this, check that your session may read ECS.",
  noCluster: (cluster: string, region: string) =>
    `The stack says it built the ECS cluster ${cluster}, but ECS in ${region} does not know a cluster by that name.`,
  noClusterFix: (stack: string) =>
    `Someone may have deleted the cluster outside CloudFormation. Run step A05e again, or check ${stack} for drift.`,
  notActive: (cluster: string, status: string) =>
    `The ECS cluster ${cluster} is ${status}, not ACTIVE, so it cannot run Warden's tasks.`,
  notActiveFix: (stack: string) => `Run step A05e again, or check ${stack} for drift.`,
  done: (cluster: string) => `Warden's network and the ECS cluster ${cluster} are ready.`,
};

export const ECS_R11 = {
  stackLabel: "Stack",
  servicesLabel: "Services",
  imageLabel: "Image",
  notReadHere: "Warden did not read ECS from here, so it cannot say whether the tasks are running.",
  notReadHereFix:
    "Run the checklist from `warden setup` on your own computer. The page on your console endpoint does not read ECS.",
  unread: (why: string) => `Warden could not read what ECS is running (${why}), so it does not claim anything.`,
  unreadFix: "This row checks again by itself. If it keeps saying this, check that your session may read ECS.",
  noStack: (stack: string) => `Warden's tasks have not been started: there is no stack named ${stack}.`,
  noStackFix: "Run step A05e, then step A11e.",
  tasksOff: (stack: string) => `The stack ${stack} is built, but its tasks are switched off.`,
  tasksOffFix: "Run step A11e. It registers the tasks and starts them.",
  building: (stack: string, status: string) => `${stack} is still being changed (${status}).`,
  buildingFix: "Nothing to do but wait. This row checks again by itself.",
  broken: (stack: string, status: string) =>
    `${stack} is in the state ${status}, which means its last change did not finish.`,
  brokenFix: (stack: string) =>
    `Open ${stack} in CloudFormation and read its events to see which resource failed. Fix that, then run step A11e again.`,
  noTaskDefinitions: (stack: string) =>
    `${stack} reports no task definitions, so the revisions ECS runs cannot be checked.`,
  serviceMissing: (name: string, cluster: string) =>
    `The stack says it made the service ${name}, but cluster ${cluster} has none by that name.`,
  serviceMissingFix: "Run step A11e again, and look in CloudTrail for who deleted the service.",
  serviceNotActive: (name: string, status: string) => `The service ${name} is ${status}, not ACTIVE.`,
  serviceNotActiveFix: "Run step A11e again, and look in CloudTrail for who changed the service.",
  revision: (name: string, running: string, expected: string) =>
    `${name} is set to run ${running}, but the stack made ${expected}. A different version was registered or chosen outside Warden's install service.`,
  revisionFix:
    "Run step A11e again so the install service puts the stack's version back. In CloudTrail, look for who registered or chose the other one.",
  count: (name: string, desired: number, expected: number) =>
    `${name} is set to run ${desired} task${desired === 1 ? "" : "s"}, but this install's size needs ${expected}.`,
  countFix:
    "Run step A11e again so the install service puts the count back, and look in CloudTrail for who changed it.",
  rolloutFailed: (name: string, reason: string) =>
    `The new version of ${name} could not start, and ECS gave up on it${reason === "" ? "" : `: ${reason}`}.`,
  rolloutFailedFix: (name: string, newest: string) =>
    `${newest === "" ? "" : `ECS's latest message for ${name}: ${newest} `}Look at why the tasks stopped (the command lists them), fix that, then run step A11e again.`,
  stoppedCommand: (region: string) =>
    `aws ecs list-tasks --region ${region} --cluster wardensec --desired-status STOPPED`,
  tasksKeepFailing: (name: string, failed: number) =>
    `${name} has failed to start ${failed} task${failed === 1 ? "" : "s"} in a row.`,
  rolling: (name: string) => `${name} is changing from one version to the next.`,
  rollingFix: "Nothing to do but wait. This row checks again by itself.",
  starting: (name: string, running: number, desired: number) =>
    `${name} has ${running} of ${desired} task${desired === 1 ? "" : "s"} running.`,
  startingFix:
    "Tasks take about a minute to start, and longer the first time an image is pulled. This row checks again by itself.",
  restarting: (name: string, restarts: number, windowMinutes: number, reason: string, logGroup: string) =>
    `${name} is restarting (${restarts} non-deployment stops in the last ${windowMinutes} minutes; last exit: ${reason}; logs: ${logGroup}).`,
  restartingFix: (name: string, logGroup: string) =>
    `Inspect recent task stops for ${name} and its CloudWatch log group ${logGroup}, resolve the exit cause (for example memory ceiling or configuration), then recheck.`,
  unhealthyAfterWait: (name: string, running: number, desired: number, reason: string | null, logGroup: string) =>
    `${name} stayed at ${running} of ${desired} task${desired === 1 ? "" : "s"} running past the stability window${reason === null ? "" : ` (last exit: ${reason})`}; check ${logGroup}.`,
  stuck: (family: string, task: string, waited: number) =>
    `The ${family} task ${task} has been waiting to start for ${minutes(waited)}, and ECS has reported no error.`,
  stuckFix:
    "This usually means ECS could not give the task its role, or the task cannot reach one of the VPC's private endpoints. Check that the task role trusts ECS tasks of cluster wardensec (it needs both trust statements), and that the VPC has endpoints for logs and secretsmanager as well as ecr and S3.",
  stuckCommand: (region: string, task: string) =>
    `aws ecs describe-tasks --region ${region} --cluster wardensec --tasks ${task} --query 'tasks[0].[lastStatus,stoppedReason,containers[0].reason]'`,
  imageForeign: (name: string, digest: string, release: string, wanted: string) =>
    `A ${name} task runs an image (${digest}) that is not release ${release}, whose image is ${wanted}.`,
  imageForeignFix: "Run step A11e again so the install service starts the tasks from the signed release.",
  taskRevision: (name: string) =>
    `A ${name} task is still running on a task definition outside the current stack revision.`,
  imageUnreported: (name: string) =>
    `ECS has not yet reported which image the ${name} tasks run, so they cannot be held to the release.`,
  imageUnreportedFix: "This row checks again by itself.",
  stackImageForeign: (stack: string, digest: string, release: string, wanted: string) =>
    `${stack} was applied with the image ${digest}, which is not release ${release}, whose image is ${wanted}.`,
  stackImageForeignFix: "Run step A11e again so the install service plans the tasks from the signed release.",
  pullFailed: (service: string, reason: string) =>
    `The ECS runtime could not pull the signed image for ${service} (${reason}).`,
  pullImageUnread: "Warden could not identify the signed image for this install.",
  pullUnread: "Warden could not read the stopped tasks. ECS's image pull could not be checked.",
  pullFix: "Check the task execution role, ECR endpoints and S3 gateway endpoint, then retry setup.",
  stackEventsFix: (stack: string) => `Read the events for ${stack} in CloudFormation to see why it stopped.`,
  imageUnproved: "The running tasks have not proved the signed image yet.",
  imageDone: (release: string) => `All running tasks use release ${release}'s image.`,
  imageNotCompared:
    "The running images were not compared with a release here: the stack's own revisions were. The install service holds the stack to the release every hour.",
  done: (services: number) =>
    `All ${services} Warden services are running at the counts this install needs, from the stack's own versions, and the console is healthy.`,
};

export const ECS_R13 = {
  tasksLabel: "Tasks",
  scheduleLabel: "Scan schedule",
  notReadHere:
    "Warden did not read ECS from here, so it cannot say whether the tasks and the scan schedule are working.",
  notReadHereFix:
    "Run the checklist from `warden setup` on your own computer. The page on your console endpoint does not read ECS.",
  unread: (why: string) => `Warden could not read the tasks ECS has run (${why}), so it does not claim anything.`,
  healthy: "No task has stopped on an error, and the scan schedule is starting tasks.",
  fault: (family: string, task: string, detail: string) => `The ${family} task ${task} stopped on an error: ${detail}.`,
  faultFix: "Look at why it stopped, fix that, then check this row again. The command shows the task's reason.",
  faultCommand: (region: string, task: string) =>
    `aws ecs describe-tasks --region ${region} --cluster wardensec --tasks ${task} --query 'tasks[0].[stopCode,stoppedReason,containers[].[name,exitCode,reason]]'`,
  exited: (code: number, reason: string) =>
    `a container exited with code ${code}${reason === "" ? "" : ` (${reason})`}`,
  failedToStart: (reason: string) => `ECS could not start it${reason === "" ? "" : `: ${reason}`}`,
  stopped: (reason: string) => reason,
  pullHint: ". ECS could not fetch the image or a secret: check the VPC's ecr, S3, logs and secretsmanager endpoints",
  laneNotRunning: "The always-on event reader is not running.",
  laneFix: "Look at the wardensec-lane service's events in ECS. This row checks again by itself.",
  restarting: (family: string, restarts: number, windowMinutes: number, reason: string, logGroup: string) =>
    `${family} is restarting (${restarts} non-deployment stops in the last ${windowMinutes} minutes; last exit: ${reason}; logs: ${logGroup}).`,
  restartingFix: (logGroup: string) =>
    `Read the stopped task reason and CloudWatch log group ${logGroup} to fix the restart loop before trusting the service.`,
  silent: (since: number, stackAge: number) =>
    `The schedule should start a scan task every 5 minutes, but none has started in the last ${minutes(since)} (the stack finished ${minutes(stackAge)} ago).`,
  silentFix:
    "A schedule whose role ECS refuses leaves no task and no error behind. Look at the schedule wardensec-scanner in the group wardensec-ecs, and at the scan task role: it must trust ECS tasks of cluster wardensec (both trust statements), and the schedule's role must be allowed to start the task and pass those roles.",
  silentCommand: (region: string) =>
    `aws scheduler get-schedule --region ${region} --group-name wardensec-ecs --name wardensec-scanner --query '[State,Target.RoleArn]'`,
  waitFix:
    "The schedule starts a scan task every 5 minutes, and the task begins a full scan when one is due. Nothing to do but wait.",
  firstCycleLabel: "Lane queue wait",
  firstCycleWithin: (ageS: number) =>
    `The oldest event waiting for the event reader is ${ageS} seconds old, inside the 600-second bound for its first cycle.`,
  firstCycleUnread:
    "How long events have waited for the event reader could not be read, so its first cycle is not claimed yet.",
  firstCycleLate: (ageS: number) =>
    `Events waited too long for the event reader in its first hour: the oldest waiting event reached ${ageS} seconds, past the 600-second bound.`,
  firstCycleFix:
    "Look at the wardensec-lane service and the wardensec-lane queue in ECS and SQS. This row checks again by itself.",
};
