import { parseUtcSeconds } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { sha256Hex } from "../model/primitives.js";
import type { EmberHit } from "./match.js";

export type EmberControls = Pick<FoldState["witness_records"], "drills" | "exceptions">;
export const EMBER_LABELS = ["drill", "during_drill", "excepted"] as const;
export interface EmberDisposition {
  readonly label: (typeof EMBER_LABELS)[number];
  readonly decision: string;
}

const PRINCIPAL =
  /^arn:aws(?:-[a-z]+)*:(?:iam::[0-9]{12}:(?:user|role)\/[!-~]{1,512}|sts::[0-9]{12}:assumed-role\/[!-~]{1,512})$/;

export function emberPrincipalHash(arn: string | null | undefined): string | undefined {
  return arn && PRINCIPAL.test(arn) ? sha256Hex(arn) : undefined;
}

export function isEmberValueRead(source: string, name: string, touch: Pick<EmberHit, "kind" | "via">): boolean {
  if (touch.via !== "target") return false;
  if (touch.kind === "secret" && source === "secretsmanager.amazonaws.com")
    return name === "GetSecretValue" || name === "BatchGetSecretValue";
  return (
    touch.kind === "parameter" &&
    source === "ssm.amazonaws.com" &&
    (name === "GetParameter" || name === "GetParameters" || name === "GetParametersByPath")
  );
}

export function emberDisposition(
  controls: EmberControls,
  touch: Pick<EmberHit, "h" | "kind" | "via">,
  event: {
    readonly time: string | null;
    readonly source: string;
    readonly name: string;
    readonly principals: readonly (string | undefined)[];
  },
): EmberDisposition | undefined {
  const at = event.time === null ? null : parseUtcSeconds(event.time.replace(/\.000Z$/, "Z"));
  if (at === null) return undefined;
  const drill = controls.drills.find(
    (d) => d.effective_at < at && d.not_before_ms <= at && at < d.not_after_ms && d.h.includes(touch.h),
  );
  if (drill !== undefined) {
    return {
      label: event.principals.includes(drill.principal_arn_sha256) ? "drill" : "during_drill",
      decision: drill.by,
    };
  }
  if (!isEmberValueRead(event.source, event.name, touch)) return undefined;
  const except = controls.exceptions.find(
    (x) =>
      x.effective_at < at &&
      at < x.expires_ms &&
      event.principals.includes(x.principal_arn_sha256) &&
      (x.h === "all" || x.h.includes(touch.h)),
  );
  return except === undefined ? undefined : { label: "excepted", decision: except.by };
}

export const isExpectedEmberTouch = (label: unknown): boolean => label === "drill" || label === "excepted";

export const emberTouchKey = (touch: Pick<EmberHit, "h" | "via">): string => `${touch.h}:${touch.via}`;
