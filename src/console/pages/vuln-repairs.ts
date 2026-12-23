import { VULN_FIX_TEMPLATE_IDS, type VulnFixTemplateId } from "../../agent/harden/fix-templates/vulns.js";
import { escHtml } from "../../render/escape.js";
import type { VulnUnitView } from "../model/vulns.js";
import { REPAIR_INSTRUCTIONS, REPAIR_WORDS } from "../words/vulns.js";

const BY_UNIT = {
  image: ["vuln_upgrade_image", "vuln_upgrade_helm"],
  ami_package: ["vuln_upgrade_package", "vuln_patch_ssm"],
  package: ["vuln_upgrade_package"],
  kernel: ["vuln_patch_ssm"],
  engine: ["vuln_managed_upgrade"],
  cluster: ["vuln_managed_upgrade"],
} as const satisfies Readonly<Record<VulnUnitView["kind"], readonly VulnFixTemplateId[]>>;

export function vulnUnitRepairs(unit: VulnUnitView): string {
  const ids: VulnFixTemplateId[] = [...BY_UNIT[unit.kind]];
  if (unit.matches.some(({ name }) => name?.includes(":lambda:") && name.includes(":function:")))
    ids.push("vuln_runtime_update");
  if (unit.why.some(({ kind }) => kind === "internet")) ids.push("vuln_waf_managed_rules", "vuln_revoke_ingress");
  return vulnRepairTemplates([...new Set(ids)]);
}

export function vulnRepairTemplates(ids: readonly VulnFixTemplateId[] = VULN_FIX_TEMPLATE_IDS): string {
  const rows = ids
    .map((id) => {
      const recipe = REPAIR_INSTRUCTIONS[id];
      return `<section data-repair="${id}"><h3>${escHtml(recipe.title)}</h3><dl><dt>${escHtml(REPAIR_WORDS.command)}</dt><dd>${escHtml(recipe.command)}</dd><dt>${escHtml(REPAIR_WORDS.undo)}</dt><dd>${escHtml(recipe.undo)}</dd></dl></section>`;
    })
    .join("");
  return `<details class="card fold"><summary>${escHtml(REPAIR_WORDS.title)}</summary><p>${escHtml(REPAIR_WORDS.intro)}</p>${rows}</details>`;
}
