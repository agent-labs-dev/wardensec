// None of the current stack-update approvals covers changing stack tags.
export function requireApprovedStackTags(changeSetType: unknown, hasTags: boolean): void {
  if (changeSetType !== "CREATE" && hasTags) {
    throw new Error("The stack update does not have approval to change tags.");
  }
}
