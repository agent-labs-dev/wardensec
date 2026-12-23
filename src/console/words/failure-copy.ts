// This marks authored notices. Rendering still needs to escape them.
export type FailureCopy = string & { readonly __failureCopy: unique symbol };

export function failureCopy(parts: TemplateStringsArray, ...fields: readonly (string | number)[]): FailureCopy {
  return String.raw({ raw: parts }, ...fields) as FailureCopy;
}
