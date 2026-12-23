import { z } from "zod";
import {
  BootstrapSecretName,
  ConsoleHostname,
  EdgeAlbArn,
  EdgeClientId,
  EdgeCognitoDomain,
  EdgeSubnetCidrs,
  EdgeTargetGroupArn,
  EdgeUserPoolId,
  LbControllerServiceAccount,
} from "../model/config.js";
import { hostnameIssues } from "../model/hostnames.js";
import { AccountId, Email, Region } from "../model/primitives.js";
import type { PublicSuffixList } from "../model/psl.js";
import { edgeCrossFieldIssues } from "./edge-values.js";

// The edge stack's ValuesForRender output: one line of JSON the Connect workflow takes as its only input and turns into
// the console keys of the estate's values file.

export const VALUES_FOR_RENDER_MAX_BYTES = 8192;

const StackArn = z
  .string()
  .regex(
    /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    "expected the console endpoint stack's id",
  );

export const ValuesForRender = z.strictObject({
  v: z.literal(1),
  region: Region,
  account: AccountId,
  zone: ConsoleHostname,
  zone_name_servers: z.array(ConsoleHostname).length(4, "expected the zone's 4 name servers"),
  console_hostname: ConsoleHostname,
  signing_hostname: ConsoleHostname,
  alb_arn: EdgeAlbArn,
  user_pool_id: EdgeUserPoolId,
  client_id: EdgeClientId,
  cognito_domain: EdgeCognitoDomain,
  tg_console_arn: EdgeTargetGroupArn,
  tg_signer_arn: EdgeTargetGroupArn,
  edge_subnet_cidrs: EdgeSubnetCidrs,
  setup_secret_name: BootstrapSecretName,
  first_operator: Email,
  stack_id: StackArn,
  lb_controller_service_account: LbControllerServiceAccount,
});
export type ValuesForRender = z.infer<typeof ValuesForRender>;

export type ValuesForRenderResult = { ok: true; value: ValuesForRender } | { ok: false; issues: string[] };

// The cross-field rules: one account, one region, the front door's fixed names, and a valid pair of addresses.
export function valuesForRenderIssues(v: ValuesForRender, psl?: PublicSuffixList): string[] {
  const issues = edgeCrossFieldIssues(v);
  issues.push(...hostnameIssues(v.console_hostname, v.signing_hostname, v.zone, psl));
  return issues;
}

function sentenceOf(issue: z.core.$ZodIssue): string {
  if (issue.code === "unrecognized_keys") {
    return `ValuesForRender has fields Warden does not know (${issue.keys.join(", ")}). Paste the console endpoint stack's ValuesForRender output unchanged.`;
  }
  const path = issue.path.map(String).join(".");
  return path === "" ? `ValuesForRender: ${issue.message}.` : `${path}: ${issue.message}.`;
}

// The suffix list is passed in, never found.
export function parseValuesForRender(text: string, psl?: PublicSuffixList): ValuesForRenderResult {
  if (Buffer.byteLength(text) > VALUES_FOR_RENDER_MAX_BYTES) {
    return {
      ok: false,
      issues: ["ValuesForRender is over 8,192 bytes: paste only the console endpoint stack's ValuesForRender output."],
    };
  }
  let doc: unknown;
  try {
    doc = JSON.parse(text.trim());
  } catch {
    return {
      ok: false,
      issues: [
        "ValuesForRender is not JSON: paste the whole one-line value of the console endpoint stack's ValuesForRender output.",
      ],
    };
  }
  const parsed = ValuesForRender.safeParse(doc);
  if (!parsed.success) return { ok: false, issues: parsed.error.issues.map(sentenceOf) };
  let issues: string[];
  try {
    issues = valuesForRenderIssues(parsed.data, psl);
  } catch (e) {
    issues = [`The console addresses could not be checked: ${e instanceof Error ? e.message : String(e)}.`];
  }
  return issues.length === 0 ? { ok: true, value: parsed.data } : { ok: false, issues };
}
