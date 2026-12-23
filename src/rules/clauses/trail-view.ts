// `TrailView` (`REWITNESS`): the closed projection of one CloudTrail record that an order-eligible rule's defining
// clause reads, and an `Inventory`, the only other thing a clause may consult.

import type { EventRecord, IpClass, PrincipalType, SessionIssuerType } from "../../model/event.js";
import { own } from "./event-fields.js";
import { type AddressKind, addressKind } from "./ip.js";

export type Id = string;

/** How a view names what it identifies: `id` for ARNs, keys and addresses, `name` for a user name. */
export interface Keyer {
  id(value: string): Id;
  name(value: string): Id;
}

export interface TrailCaller {
  readonly type: PrincipalType;
  readonly account: string;
  readonly arn: Id;
  readonly access_key: Id | null;
  readonly issuer: Id | null;
  readonly issuer_type: SessionIssuerType | null;
  readonly ec2_role_delivery: boolean;
}

export interface TrailView {
  /** `t/<eventID lower-case>`, the scanner's tid. */
  readonly event_id: string;
  readonly time: string;
  readonly account: string;
  readonly region: string;
  readonly event_source: string;
  readonly event_name: string;
  readonly read_only: boolean;
  readonly error_code: string | null;
  /** `userIdentity.invokedBy`, when it is a service principal; null otherwise. */
  readonly invoked_by: string | null;
  /** `vpcEndpointId` present. */
  readonly vpc_endpoint: boolean;
  readonly caller: TrailCaller;
  readonly source: { readonly ip: Id; readonly address: AddressKind };
  /** `requestParameters.userName`, named by the keyer. */
  readonly target_user: Id | null;
  /** The access key the response carries (`credentials` or `accessKey`). */
  readonly response_key: Id | null;
  /** `responseElements.ConsoleLogin` when it is Success or Failure. */
  readonly console_login: "Success" | "Failure" | null;
}

/** A minted key's owner as the inventory knows it: `arn` null when the owner is known but its ARN is not. */
export interface KeyOwner {
  readonly arn: Id | null;
}

/** What a clause may consult beyond the record. */
export interface Inventory {
  /** The source's class, or `unavailable` when a lookup the class needs failed or was throttled. */
  ipClass(view: TrailView): IpClass | "unavailable";
  /** The owner of the key a CreateAccessKey minted; null when unresolved. */
  keyOwner(view: TrailView): KeyOwner | null;
  /** The baked Tor exit list is at most 30 days old. */
  readonly tor_list_fresh: boolean;
}

// Held equal to the model's enums by trail-view.test.ts (the verifier cannot carry zod).
export const PRINCIPAL_TYPES: readonly PrincipalType[] = [
  "IAMUser",
  "AssumedRole",
  "Root",
  "AWSService",
  "FederatedUser",
  "WebIdentityUser",
  "Unknown",
];
export const ISSUER_TYPES: readonly SessionIssuerType[] = ["Role", "User", "Root"];

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const INVOKED_BY = /^[A-Za-z0-9 ._-]{1,64}$/;
const EVENT_SOURCE = /^[a-z0-9.-]+\.amazonaws\.com$/;

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/**
 * The view of an AWS-delivered CloudTrail record, or null when the record is not one a clause can read (no UUID
 * eventID, no parseable time, no account or region, a source that is not a service endpoint). Never throws.
 */
export function trailViewOfRaw(raw: unknown, key: Keyer): TrailView | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const eventId = str(own(raw, "eventID")) ?? str(own(raw, "eventId"));
  if (eventId === undefined || !UUID.test(eventId)) return null;
  const t = Date.parse(str(own(raw, "eventTime")) ?? "");
  if (Number.isNaN(t)) return null;
  const account = str(own(raw, "recipientAccountId"));
  const region = str(own(raw, "awsRegion"));
  const source = str(own(raw, "eventSource"));
  const name = str(own(raw, "eventName"));
  if (account === undefined || region === undefined || source === undefined || name === undefined) return null;
  if (!EVENT_SOURCE.test(source)) return null;

  const identity = own(raw, "userIdentity");
  const session = own(identity, "sessionContext");
  const issuer = own(session, "sessionIssuer");
  const rawType = str(own(identity, "type")) ?? "Unknown";
  const type = (PRINCIPAL_TYPES as readonly string[]).includes(rawType) ? (rawType as PrincipalType) : "Unknown";
  const invokedBy = str(own(identity, "invokedBy"));
  const principalArn =
    str(own(identity, "arn")) ??
    (type === "AWSService" ? (invokedBy ?? "AWSService") : (str(own(identity, "principalId")) ?? "unknown"));
  const accessKey = str(own(identity, "accessKeyId"));
  const issuerArn = str(own(issuer, "arn"));
  const issuerType = str(own(issuer, "type"));
  const errorRaw = str(own(raw, "errorCode"));
  const readOnly = own(raw, "readOnly");
  const sourceIp = str(own(raw, "sourceIPAddress")) ?? "";
  const vpce = own(raw, "vpcEndpointId");
  const response = own(raw, "responseElements");
  const responseKey =
    str(own(own(response, "credentials"), "accessKeyId")) ?? str(own(own(response, "accessKey"), "accessKeyId"));
  const userName = str(own(own(raw, "requestParameters"), "userName"));
  const login = own(response, "ConsoleLogin");

  return {
    event_id: `t/${eventId.toLowerCase()}`,
    time: new Date(t).toISOString(),
    account,
    region,
    event_source: source,
    event_name: name,
    read_only: readOnly === true || readOnly === "true",
    error_code: errorRaw === undefined ? null : errorRaw.replace(/[^A-Za-z0-9._]/g, "").slice(0, 64) || "Unknown",
    invoked_by: invokedBy !== undefined && INVOKED_BY.test(invokedBy) ? invokedBy : null,
    vpc_endpoint: vpce !== undefined && vpce !== null,
    caller: {
      type,
      account: str(own(identity, "accountId")) ?? account,
      arn: key.id(principalArn),
      access_key: accessKey === undefined ? null : key.id(accessKey),
      issuer: issuerArn === undefined ? null : key.id(issuerArn),
      issuer_type:
        issuerType !== undefined && (ISSUER_TYPES as readonly string[]).includes(issuerType)
          ? (issuerType as SessionIssuerType)
          : null,
      ec2_role_delivery: own(session, "ec2RoleDelivery") !== undefined,
    },
    source: { ip: key.id(sourceIp), address: addressKind(sourceIp) },
    target_user: userName === undefined ? null : key.name(userName),
    response_key: responseKey === undefined ? null : key.id(responseKey),
    console_login: login === "Success" || login === "Failure" ? login : null,
  };
}

/** The view of the scanner's normalised record: what the rule module hands its clause. */
export function trailViewOfRecord(e: EventRecord): TrailView {
  const userName = e.request.userName;
  const login = e.request.ConsoleLogin;
  const address: AddressKind =
    e.src.net_h === undefined
      ? "none"
      : e.src.addr === "v6"
        ? "ipv6"
        : e.src.addr === "private"
          ? "ipv4_private"
          : "ipv4_public";
  return {
    event_id: e.tid,
    time: e.time,
    account: e.account,
    region: e.region,
    event_source: e.event_source,
    event_name: e.event_name,
    read_only: e.read_only,
    error_code: e.error_code ?? null,
    invoked_by: e.invoked_by ?? null,
    vpc_endpoint: e.vpc_endpoint === true,
    caller: {
      type: e.principal.type,
      account: e.principal.account,
      arn: e.principal.arn_h,
      access_key: e.principal.access_key_h ?? null,
      issuer: e.principal.session_issuer_h ?? null,
      issuer_type: e.principal.session_issuer_type ?? null,
      ec2_role_delivery: e.principal.ec2_role_delivery,
    },
    source: { ip: e.src.ip_h, address },
    target_user: typeof userName === "string" ? userName : null,
    response_key: e.response_ref?.access_key_h ?? null,
    console_login: login === "Success" || login === "Failure" ? login : null,
  };
}

/**
 * The scanner's inventory over its own run: the class the normaliser's classifier gave each event (its live egress
 * inventory), and a minted key's owner from the run's iam snapshot when the rule supplies one.
 */
export function runInventory(
  events: Iterable<EventRecord>,
  keyOwner: (view: TrailView) => KeyOwner | null = () => null,
): Inventory {
  const classes = new Map<string, IpClass>();
  for (const e of events) classes.set(e.tid, e.src.ip_class);
  return {
    ipClass: (view) => classes.get(view.event_id) ?? "unavailable",
    keyOwner,
    tor_list_fresh: true,
  };
}
