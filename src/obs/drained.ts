import { ExitCode } from "../model/exit.js";
import { closedMember } from "./fields.js";
import type { ObsLog } from "./log.js";

// The resource types Node names in getActiveResourcesInfo: each is a closed token in the drained line.
export const ACTIVE_RESOURCES = [
  "Timeout",
  "Immediate",
  "TCPWRAP",
  "TCPSERVERWRAP",
  "TTYWRAP",
  "PipeWrap",
  "FSReqCallback",
  "FSReqPromise",
  "FileHandle",
  "GetAddrInfoReqWrap",
  "QueryReqWrap",
  "TLSWRAP",
  "HTTPINCOMINGMESSAGE",
  "HTTPCLIENTREQUEST",
  "ProcessWrap",
  "SignalWrap",
  "StatWatcher",
  "FSEventWrap",
  "Zlib",
  "WriteWrap",
  "ShutdownWrap",
  "UDPWRAP",
  "WorkerThread",
] as const;

export interface DrainedGuardDeps {
  log: ObsLog;
  active: () => readonly string[];
  exit: (code: number) => void;
}

export interface DrainedGuard {
  // The process's beforeExit handler: fires once, and only while the command has not settled.
  onBeforeExit: () => void;
  settle: () => void;
}

// The event loop drained before the command returned: a stalled process. It exits FAILED (1) with
// process.loop.drained in the log, so exit 70 keeps its one meaning, a run that ended carrying SELF_DRIFT.
export function drainedGuard(deps: DrainedGuardDeps): DrainedGuard {
  let settled = false;
  return {
    onBeforeExit: () => {
      if (settled) return;
      settled = true;
      deps.log.fatal("process.loop.drained", {
        active: deps.active().map((name) => closedMember(ACTIVE_RESOURCES, name)),
      });
      deps.exit(ExitCode.FAILED);
    },
    settle: () => {
      settled = true;
    },
  };
}
