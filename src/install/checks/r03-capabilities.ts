import type { CapabilityManifest, CapabilityReceive } from "../../model/capabilities.js";
import { isExampleValue } from "../../model/example-values.js";
import { bundleFailure } from "../bundle.js";
import {
  type Evidence,
  fixOf,
  hubStack,
  needsOf,
  operatorRoleName,
  type RowDeps,
  releaseTemplate,
  rowResult,
  tryLink,
} from "../context.js";
import { abbreviate, R3 } from "../copy.js";
import { planSummary } from "../plan.js";
import { switchRoleUrl, updateStackUrl } from "../urls.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R3. That is load-bearing and must stay: reading the operator's estate here would make the hash per-estate and destroy
// the comparison. The hashes, the counts and the ReviewedCapabilities comparison are reads of this release and of the
// live stacks, and are left exactly as they were.

export function r03Capabilities(deps: RowDeps): InstallCheck {
  return { id: "R3", needs: needsOf("R3"), phase: 1, run: (ctx) => checkCapabilities(deps, ctx) };
}

// What this release writes to, with a binding that can only be the example estate's named by its role.
function writeTarget(where: string): string {
  const s3 = /^s3:\/\/([^/]+)\/(.+)$/.exec(where);
  if (s3 !== null && isExampleValue(s3[1] ?? "")) return R3.stateBucket(s3[2] ?? "");
  return isExampleValue(where) ? R3.exampleBinding : where;
}

// Which of this install's own addresses a receive entry is on, taken from the manifest itself: the service behind each
// host is release-wide, so the host the console service answers on is the console address whatever it is called, and
// the setup page's entry shares that host.
function addressRoles(receive: readonly CapabilityReceive[]): Map<string, string> {
  const roles = new Map<string, string>();
  for (const r of receive) {
    if (r.to.startsWith("wardensec-console:")) roles.set(r.host, R3.consoleAddress);
    else if (r.to.startsWith("wardensec-signer:")) roles.set(r.host, R3.signingAddress);
  }
  return roles;
}

function receivePlace(r: CapabilityReceive, roles: ReadonlyMap<string, string>): string {
  if (!isExampleValue(r.host)) return `${r.host}${r.path ?? ""}`;
  const role = roles.get(r.host) ?? R3.installAddress;
  return r.path === undefined ? role : `${role} at ${r.path}`;
}

// A dialled host by what it is.
function dialKind(host: string): string {
  if (/^public-keys\.auth\.elb\./.test(host)) return R3.dialAlbKeys;
  if (host.startsWith("aws-apis:") || /\.amazonaws\.com$/.test(host)) return R3.dialAwsApis;
  if (host.startsWith("dns:")) return R3.dialPublicDns;
  return isExampleValue(host) ? R3.dialOwnAddresses : host;
}

function dialKinds(hosts: readonly string[]): string[] {
  return [...new Set(hosts.map(dialKind))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function manifestEvidence(m: CapabilityManifest): Evidence[] {
  const roles = addressRoles(m.receive);
  return [
    { label: R3.declaredLabel, value: R3.declared },
    { label: R3.manifestLabel, value: `${m.release} · ${m.sha256}` },
    { label: R3.readsLabel, value: R3.reads(m.read.aws_roles.length, Object.keys(m.read.kubernetes).length) },
    { label: R3.writesLabel, value: m.write.map((w) => `${w.who}: ${writeTarget(w.where)}`).join("; ") || R3.none },
    {
      label: R3.dialsLabel,
      value: R3.dials({
        scanner: m.dial.scanner_proxy.length,
        sink: dialKinds(m.dial.sink),
        console: dialKinds(m.dial.console_proxy),
        responder: dialKinds(m.dial.install_responder),
      }),
    },
    {
      label: R3.receivesLabel,
      value:
        m.receive
          .map((r) => `${receivePlace(r, roles)} (${r.auth}${r.until === undefined ? "" : `, until ${r.until}`})`)
          .join("; ") || R3.none,
    },
    { label: R3.secretsLabel, value: m.secrets.map((x) => x.name).join("; ") || R3.none },
    {
      label: R3.planLabel,
      value: m.plan === undefined || m.plan.length === 0 ? R3.planNone : R3.plan(planSummary(m.plan)),
    },
  ];
}

async function checkCapabilities(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  let manifest: CapabilityManifest;
  try {
    manifest = deps.bundle.capabilities();
  } catch (e) {
    // The remedy comes from the bundle, not from here.
    const file = bundleFailure(e);
    return rowResult(
      ctx,
      "R3",
      "problem",
      R3.manifestBroken(file?.reason ?? "it did not load"),
      [],
      fixOf(file?.remedy ?? R3.manifestBrokenFix),
    );
  }
  const evidence = manifestEvidence(manifest);
  const hub = await hubStack(ctx);
  // `act` is the act that submits this stack's template, because that is what a remedy has to name.
  const stacks: { name: string; act: string; reviewed: string | undefined; link: string | undefined }[] = [
    {
      name: ctx.stack.stackName,
      act: R3.edgeAct,
      reviewed: ctx.stack.parameters.ReviewedCapabilities,
      link: tryLink(() =>
        updateStackUrl({
          region: s.region,
          stackId: ctx.stack.stackId,
          templateUrl: releaseTemplate(ctx, deps, "edge"),
        }),
      ),
    },
  ];
  if (hub !== null) {
    stacks.push({
      name: hub.name,
      act: R3.hubAct,
      reviewed: hub.parameters.ReviewedCapabilities,
      link: tryLink(() =>
        switchRoleUrl({
          account: s.account,
          roleName: operatorRoleName(hub, "IacDeployRoleName"),
          redirectUri: updateStackUrl({
            region: s.region,
            stackId: hub.id,
            templateUrl: releaseTemplate(ctx, deps, "hub"),
          }),
        }),
      ),
    });
  }
  for (const st of stacks) {
    evidence.push({
      label: R3.reviewedLabel(st.name),
      value:
        st.reviewed === undefined ? R3.notCarriedValue : st.reviewed === "" ? R3.none : abbreviate(st.reviewed, 12),
    });
  }
  for (const st of stacks) {
    if (st.reviewed === undefined) continue;
    const summary =
      st.reviewed === ""
        ? R3.neverReviewed(st.name, manifest.sha256)
        : st.reviewed !== manifest.sha256
          ? R3.changed(st.name, st.reviewed, manifest.sha256)
          : null;
    if (summary !== null) {
      return rowResult(
        ctx,
        "R3",
        "problem",
        summary,
        evidence,
        fixOf(R3.reviewFix(st.act, st.name), st.link, R3.reviewCommand),
      );
    }
  }
  const uncarried = stacks.find((st) => st.reviewed === undefined);
  if (uncarried !== undefined) {
    return rowResult(ctx, "R3", "needs_you", R3.notCarried(uncarried.name), evidence, fixOf(R3.notCarriedFix));
  }
  return rowResult(ctx, "R3", "done", R3.done(manifest.sha256), evidence);
}
