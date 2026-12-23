import { canonical } from "../policy/canonical.js";
import type {
  AttemptAdmission,
  AttemptOutcome,
  AttemptRecord,
  AuthorityTable,
  Denial,
  LocalRefusal,
  Manifest,
  Operation,
  Phase,
  Receipt,
  Scope,
  WorkerBinding,
} from "./contract.js";
import { operationLinks } from "./links.js";
import { emitAuthorityTable, emitManifest, readAuthorityTable, readManifest } from "./manifest-schema.js";
import { deriveReceipt } from "./receipts.js";
import { readWorkerBinding } from "./worker-schema.js";

type Authority = AuthorityTable["authorities"][number];

export interface HandleBinding {
  readonly producer: string;
  readonly consumer: string;
  readonly kind: "dependency" | "page";
  readonly parent: string;
  readonly scope: Scope;
  readonly run: string;
  readonly generation: number;
}

export interface HandleReference {
  readonly token: string;
  readonly binding: HandleBinding;
}

export interface AdmissionRequest {
  readonly worker: WorkerBinding;
  readonly operation: string;
  readonly authority: string;
  readonly input: unknown;
  readonly parent: string;
  readonly page: HandleReference | null;
  readonly handles: Readonly<Record<string, HandleReference>>;
  readonly pageNumber: number | null;
  readonly retryOf: number | null;
}

export interface BrokerState {
  readonly phase: Phase;
  readonly acknowledged: boolean;
  readonly mfaEligible: boolean;
  readonly generation: number;
}

function safeWorker(input: unknown): boolean {
  try {
    readWorkerBinding(input);
    return true;
  } catch {
    return false;
  }
}

function equal(a: unknown, b: unknown): boolean {
  return canonical(a) === canonical(b);
}

export function authorityFor(table: AuthorityTable, operation: Operation, scope: Scope): Authority | undefined {
  if (
    operation.scope === "global" &&
    !table.authorities.some((row) => row.partition === scope.partition && row.region === scope.region)
  )
    return undefined;
  return table.authorities.find(
    (row) =>
      row.id === operation.authority &&
      row.partition === scope.partition &&
      row.region === (operation.scope === "global" ? null : scope.region),
  );
}

export function validHandle(reference: HandleReference, expected: HandleBinding): boolean {
  return /^[A-Za-z0-9_-]{32,128}$/.test(reference.token) && equal(reference.binding, expected);
}

export function partialCoverage(operation: string, scope: Scope, pages: number) {
  return {
    status: "partial" as const,
    operation,
    scope,
    completedPages: pages,
    unread: "Remaining pages or attempts were not read.",
    next: "Install Warden or rerun scoped to a Region to read more.",
  };
}

// This ledger takes an already verified release binding and broker-owned handle metadata.
// The broker owns verification, token lookup, timing and the socket. The callback admits the attempt.
export class Admission {
  private readonly attempts: AttemptRecord[] = [];
  private readonly started: AttemptAdmission[] = [];
  private readonly local: LocalRefusal[] = [];
  private readonly consumed = new Map<string, number>();
  private readonly regions: readonly string[];
  private readonly artifactsVerified: boolean;
  private readonly manifest: Manifest;
  private readonly table: AuthorityTable;
  private pending = false;

  constructor(
    manifest: Manifest,
    table: AuthorityTable,
    private readonly binding: WorkerBinding,
    private readonly run: string,
    regions: readonly string[] = [binding.scope.region],
  ) {
    const contract = emitManifest(manifest);
    const authorities = emitAuthorityTable(table);
    this.artifactsVerified =
      contract.sha256 === binding.release.manifestSha256 && authorities.sha256 === binding.release.authoritySha256;
    this.manifest = readManifest(contract.bytes);
    this.table = readAuthorityTable(authorities.bytes);
    this.binding = readWorkerBinding(binding);
    this.regions = [...regions];
  }

  get admissions(): readonly AttemptAdmission[] {
    return structuredClone(this.started);
  }

  get records(): readonly AttemptRecord[] {
    return structuredClone(this.attempts);
  }
  get refusals(): readonly LocalRefusal[] {
    return structuredClone(this.local);
  }

  private denial(request: AdmissionRequest, state: BrokerState, operation: Operation | undefined): Denial | null {
    if (
      !this.artifactsVerified ||
      !safeWorker(request.worker) ||
      request.worker.version !== 1 ||
      this.binding.version !== 1 ||
      !equal(request.worker.release, this.binding.release) ||
      request.worker.command !== this.binding.command
    )
      return "release";
    if (
      operation &&
      (operation.phase !== state.phase ||
        (operation.phase === "inventory" &&
          (!state.acknowledged ||
            !this.attempts.some(
              (attempt) =>
                attempt.operation === "sts.identity" &&
                attempt.outcome === "complete" &&
                attempt.generation === state.generation,
            ))) ||
        (operation.phase === "mfa" && (!state.acknowledged || !state.mfaEligible)))
    )
      return "phase";
    const scope = request.worker.scope;
    if (
      !operation?.commands.includes(request.worker.command) ||
      request.authority !== operation.authority ||
      !authorityFor(this.table, operation, scope)
    )
      return "operation";
    if (
      scope.account !== this.binding.scope.account ||
      scope.partition !== this.binding.scope.partition ||
      !this.regions.includes(scope.region) ||
      (operation.scope === "global" && scope.region !== this.binding.scope.region)
    )
      return "scope";
    const link = operationLinks(operation.id);
    if (
      !request.input ||
      typeof request.input !== "object" ||
      Array.isArray(request.input) ||
      !equal(Object.keys(request.input).sort(), Object.keys(link).sort()) ||
      !equal(Object.keys(request.handles).sort(), Object.keys(link).sort())
    )
      return "input";
    const expected = {
      consumer: operation.id,
      parent: request.parent,
      scope,
      run: this.run,
      generation: state.generation,
    };
    for (const [slot, { producer }] of Object.entries(link)) {
      const ref = request.handles[slot];
      if (
        !ref ||
        (request.input as Record<string, unknown>)[slot] !== ref.token ||
        !validHandle(ref, { ...expected, producer, kind: "dependency" })
      )
        return "handle";
    }
    const paged = operation.pageAttempts !== null;
    if (
      paged !== (request.pageNumber !== null) ||
      (paged && (!Number.isSafeInteger(request.pageNumber) || (request.pageNumber ?? 0) < 1)) ||
      (request.page &&
        (!paged ||
          !validHandle(request.page, { ...expected, producer: operation.id, kind: "page" }) ||
          (this.consumed.has(request.page.token) && this.consumed.get(request.page.token) !== request.retryOf)))
    )
      return "handle";
    if (paged && (request.pageNumber ?? 0) > 1 !== (request.page !== null)) return "handle";

    const scopeKey = (candidate: Scope) =>
      operation.scope === "global"
        ? candidate.partition === scope.partition && candidate.account === scope.account
        : equal(scope, candidate);
    const previous = this.attempts.filter((attempt) => attempt.operation === operation.id && scopeKey(attempt.scope));
    const family = this.attempts.filter(
      (attempt) =>
        this.manifest.operations.find((candidate) => candidate.id === attempt.operation)?.family === operation.family,
    );
    const budget = this.manifest.familyLimits[operation.family];
    const item = previous.filter(({ parent, page }) => parent === request.parent && page === request.pageNumber);
    const retry = item.find(({ ordinal }) => ordinal === request.retryOf);
    if (
      request.retryOf !== null &&
      (!retry ||
        retry.page !== request.pageNumber ||
        !["throttled", "denied"].includes(retry.outcome) ||
        (retry.generation === state.generation
          ? retry.outcome !== "throttled"
          : !state.mfaEligible || retry.outcome !== "denied" || state.generation !== retry.generation + 1) ||
        item.length > this.manifest.limits.retriesPerItem)
    )
      return "budget";
    if (
      operation.phase === "mfa" &&
      !this.attempts.some(({ outcome, generation }) => outcome === "denied" && generation === state.generation)
    )
      return "phase";
    if (
      paged &&
      (request.pageNumber ?? 0) > 1 &&
      !previous.some(
        ({ parent, page, outcome }) =>
          parent === request.parent && page === (request.pageNumber ?? 0) - 1 && outcome === "complete",
      )
    )
      return "handle";
    if (
      this.pending ||
      (item.length > 0 && request.retryOf === null && (paged || operation.scope === "global")) ||
      this.started.length >= this.manifest.limits.attemptStarts ||
      family.length >= budget.aggregate ||
      family.filter((attempt) => scopeKey(attempt.scope)).length >= budget.regional ||
      (operation.phase === "identity" &&
        this.attempts.filter((attempt) => attempt.operation === operation.id).length >=
          this.manifest.limits.identityAttempts) ||
      (operation.phase === "mfa" &&
        this.attempts.filter((attempt) => attempt.operation === operation.id).length >=
          this.manifest.limits.mfaIssuanceAttempts) ||
      (paged &&
        (previous.length >= (operation.pageAttempts ?? 0) ||
          (request.pageNumber ?? 0) > this.manifest.limits.completedPages))
    )
      return "budget";
    return null;
  }

  async admit(
    request: AdmissionRequest,
    state: BrokerState,
    send: (operation: Operation, authority: Authority, admission: AttemptAdmission) => Promise<AttemptOutcome>,
  ) {
    const operation = this.manifest.operations.find(({ id }) => id === request.operation);
    const reason = this.denial(request, state, operation);
    const scope = structuredClone(safeWorker(request.worker) ? request.worker.scope : this.binding.scope);
    const shared = {
      run: this.run,
      manifestSha256: this.binding.release.manifestSha256,
      operation: request.operation,
      scope,
    };
    if (reason || !operation) {
      const refusal = { ...shared, reason: reason ?? ("operation" as const) };
      this.local.push(refusal);
      return {
        kind: "refused" as const,
        refusal,
        coverage:
          refusal.reason === "budget"
            ? partialCoverage(request.operation, scope, this.summary(request.operation, scope).pages)
            : null,
      };
    }
    const authority = authorityFor(this.table, operation, scope);
    if (!authority) throw new Error("admission lost its authority");
    this.pending = true;
    const ordinal = this.started.length + 1;
    const admission = {
      ...shared,
      ordinal,
      generation: state.generation,
      parent: request.parent,
      page: request.pageNumber,
    };
    this.started.push(admission);
    if (request.page) this.consumed.set(request.page.token, ordinal);
    let outcome: AttemptOutcome;
    try {
      outcome = await send(structuredClone(operation), structuredClone(authority), structuredClone(admission));
    } catch {
      outcome = "unavailable";
    } finally {
      this.pending = false;
    }
    const attempt = { ...admission, outcome };
    this.attempts.push(attempt);
    return { kind: "admitted" as const, attempt: structuredClone(attempt) };
  }

  summary(operation: string, scope: Scope): Receipt {
    return deriveReceipt(
      operation,
      scope,
      this.binding.release.manifestSha256,
      this.started,
      this.attempts,
      this.local,
    );
  }
}

export function inventoryScopes(
  table: AuthorityTable,
  operation: Operation,
  scopes: readonly Scope[],
): readonly Scope[] {
  const seen = new Set<string>();
  return scopes.filter((scope) => {
    const key = canonical([scope.account, scope.partition, operation.scope === "global" ? null : scope.region]);
    if (seen.has(key) || !authorityFor(table, operation, scope)) return false;
    seen.add(key);
    return true;
  });
}
