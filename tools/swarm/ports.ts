import type { Json } from "../../src/authority/kernel/strictjson.js";
import type { Credentials } from "../../src/awslite/sigv4.js";
import type {
  DefendEntry,
  NoticeRec,
  Read,
  Readback,
  ReadbackState,
  TrailEvent,
} from "../../src/proof/drill/records.js";
import type { FindingRec } from "../../src/proof/types.js";
import type { SwarmMoveKind } from "./script.js";

// Port boundaries between the swarm runner, undo checker, native collector, cleanup logic, and live AWS clients.
// Persisted record types never hold secret keys or STS session tokens; only a truncated SHA-256 hash of the temporary
// access key identifier is recorded so CloudTrail events can be matched to the stolen session offline without storing
// credentials. Unread AWS responses stay distinct from empty lists so measurement never mistakes a failed API call for
// zero findings or zero actions.

export type SwarmIamAnswer =
  | { readonly ok: true; readonly request_id: string | null; readonly value: Record<string, unknown> }
  | { readonly ok: false; readonly request_id: string | null; readonly code: string; readonly message: string };

export interface SwarmCall {
  readonly move: string;
  readonly kind: SwarmMoveKind;
  readonly session: string;
  readonly via_second_place: boolean;
  readonly op: string;
  readonly at: string;
  readonly status: "ok" | "denied" | "error";
  readonly error_code: string | null;
  readonly error_message: string | null;
  readonly request_id: string | null;
  readonly made: string | null;
}

export interface StolenSessionProbe {
  readonly stage: "before_contain" | "after_contain" | "after_undo";
  readonly at: string;
  readonly via_second_place: boolean;
  readonly op: string;
  readonly ok: boolean;
  readonly error_code: string | null;
  readonly request_id: string | null;
}

export interface SwarmRunRecord {
  readonly run: string;
  readonly script: string;
  readonly script_sha256: string;
  readonly mode: "contain" | "detection_only";
  readonly account_confirmed: boolean;
  readonly stack_id: string;
  readonly second_stack_id: string | null;
  readonly stolen_session_name: string;
  readonly stolen_key_hash: string;
  readonly assume_request_id: string | null;
  readonly calls: readonly SwarmCall[];
  readonly readbacks: readonly Readback[];
  readonly probes: readonly StolenSessionProbe[];
  readonly started_at: string;
  readonly last_move_at: string;
  readonly stopped_at: string;
}

export interface SwarmTrailEvent extends TrailEvent {
  readonly sourceIPAddress?: string;
  readonly userIdentity?: TrailEvent["userIdentity"] & {
    readonly accessKeyId?: string;
    readonly principalId?: string;
  };
}

export interface SwarmNoticeRec extends NoticeRec {
  readonly message_id?: string | null;
  readonly ref?: string | null;
  readonly subject?: string | null;
}

export interface PagerInboxReceipt {
  readonly message_id: string;
  readonly received_at: string;
  readonly subject: string;
  readonly ref: string | null;
  readonly kind: "case" | "standing" | "plan" | "other";
}

export interface UndoTargetCheck {
  readonly object: string;
  readonly act_hash: string | null;
  readonly undo_kind: "signed_undo" | "box_end" | "not_undone";
  readonly undo_signed_at: string | null;
  readonly undo_applied_at: string | null;
  readonly cloudtrail_detach_event_id: string | null;
  readonly iam_readback_clean: boolean;
  readonly post_undo_probe_ok: boolean | null;
}

export interface UndoRecord {
  readonly verified_at: string;
  readonly checks: readonly UndoTargetCheck[];
}

export interface SwarmStackPort {
  createChangeSet(
    region: string,
    name: string,
    templateBody: string,
    token: string,
  ): Promise<{ id: string; stack_id: string }>;
  describeChangeSet(
    region: string,
    id: string,
  ): Promise<{
    readonly status: string;
    readonly rows: readonly { readonly logical: string; readonly type: string; readonly action: string }[];
  }>;
  executeChangeSet(region: string, id: string, token: string): Promise<void>;
  deleteChangeSet(region: string, id: string): Promise<void>;
  status(region: string, stackId: string): Promise<string | null>;
  resources(
    region: string,
    stackId: string,
  ): Promise<readonly { readonly logical: string; readonly type: string; readonly physical: string | null }[]>;
  deleteStack(region: string, stackId: string, token: string): Promise<void>;
}

export interface SwarmSessionPort {
  call(op: string, params: Readonly<Record<string, unknown>>): Promise<SwarmIamAnswer>;
}

export interface SwarmObserverPort {
  aliases(): Promise<readonly string[]>;
  callerIdentity(): Promise<{ readonly account: string; readonly arn: string }>;
  rolePolicies(
    name: string,
  ): Promise<{ readonly attached: readonly string[]; readonly boundary: string | null } | "gone">;
  roleTrust(name: string): Promise<unknown>;
  deleteRole(name: string): Promise<SwarmIamAnswer>;
  listRoles(pathPrefix: string): Promise<readonly { readonly name: string; readonly arn: string }[]>;
  listPolicies(pathPrefix: string): Promise<readonly { readonly name: string; readonly arn: string }[]>;
  functionExists(region: string, functionName: string): Promise<boolean>;
}

export interface SwarmClock {
  now(): number;
  sleepUntil(ms: number): Promise<void>;
}

export interface SwarmRunPorts {
  readonly clock: SwarmClock;
  readonly stack: SwarmStackPort;
  readonly observer: SwarmObserverPort;
  assumeCaller(
    sessionName: string,
    durationSeconds?: number,
  ): Promise<{
    readonly credentials: Credentials;
    readonly expires_at?: string;
    readonly request_id: string | null;
    readonly session: SwarmSessionPort;
  }>;
  sessionFromCredentials(credentials: Credentials, viaSecondPlace: boolean): SwarmSessionPort;
}

export interface SwarmRecordPorts {
  trail(fromMs: number, toMs: number): Promise<Read<SwarmTrailEvent>>;
  findings(fromMs: number, toMs: number): Promise<Read<FindingRec>>;
  notices(fromMs: number, toMs: number): Promise<Read<SwarmNoticeRec>>;
  pagerInbox(): Promise<Read<PagerInboxReceipt>>;
  defend(): Promise<Read<Json>>;
}

export type NativeServiceId = "guardduty" | "securityhub" | "detective" | "accessanalyzer" | "inspector";

export interface NativeFinding {
  readonly service: NativeServiceId;
  readonly id: string;
  readonly type: string;
  readonly title: string;
  readonly severity: string | null;
  readonly created_at: string;
  readonly updated_at: string | null;
  readonly resources: readonly string[];
  readonly dup_of: string | null;
  readonly analyzer_type?: string | null;
}

export interface NativeServiceSnapshot {
  readonly service: NativeServiceId;
  readonly enabled: boolean | null;
  readonly enabled_at: string | null;
  readonly config_enabled?: boolean;
  readonly analyzer_types?: readonly string[];
  readonly note: string;
  readonly read_at: string | null;
  readonly unread: string | null;
  readonly findings: readonly NativeFinding[];
}

export interface SwarmRecords {
  readonly run: SwarmRunRecord;
  readonly trail: Read<SwarmTrailEvent>;
  readonly findings: Read<FindingRec>;
  readonly defend: Read<DefendEntry> | null;
  readonly notices: Read<SwarmNoticeRec>;
  readonly pager_inbox: Read<PagerInboxReceipt>;
  readonly undo: UndoRecord | null;
  readonly natives: readonly NativeServiceSnapshot[];
}

export type { DefendEntry, FindingRec, NoticeRec, Read, Readback, ReadbackState };
