// Context inputs that may lower each rule's grade, named on the finding as `lowered_by`.
export const LOWERED_BY: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "V-010": ["deploy_service_trust"],
  "V-021": ["declared_egress"],
  "V-041": ["dormant_by_design", "non_production_tag"],
  "V-051": ["no_interface_users", "no_regional_storage_references"],
});

// What decides a lowered grade beyond the declared needs: records read when present, and Known good lists consulted.
export const LOWERING_READS: Readonly<
  Record<string, { readonly records: readonly string[]; readonly knownGood: readonly string[] }>
> = Object.freeze({
  "V-010": { records: [], knownGood: [] },
  "V-021": { records: ["k8s.ingress", "k8s.service"], knownGood: ["network.org_egress_cidrs"] },
  "V-041": { records: ["eks.cluster"], knownGood: ["allowlists.dormant_by_design"] },
  "V-051": { records: [], knownGood: [] },
});
