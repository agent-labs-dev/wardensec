export const OWN_HEALTH_RULE = "V-025";
export const CHART_GATE_TITLE = "Warden's own gate role can change Warden's own named roles";

export function isOwnFinding(f: { readonly rule_id: string; readonly title?: string }): boolean {
  return f.rule_id === OWN_HEALTH_RULE || (f.rule_id === "V-012" && f.title === CHART_GATE_TITLE);
}
