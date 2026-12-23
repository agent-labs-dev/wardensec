import { type OperationRef, WindowDiagnostic, type WindowPort } from "../install/deploy-window.js";

export const TERMINAL_STACK_STATUS =
  /^(CREATE_COMPLETE|CREATE_FAILED|UPDATE_COMPLETE|UPDATE_FAILED|UPDATE_ROLLBACK_COMPLETE|UPDATE_ROLLBACK_FAILED|ROLLBACK_COMPLETE|ROLLBACK_FAILED|DELETE_COMPLETE|DELETE_FAILED|IMPORT_COMPLETE|IMPORT_ROLLBACK_COMPLETE|IMPORT_ROLLBACK_FAILED)$/;

/** A different token is evidence only for a completed, separately verified deletion.
 * The paired retirement and delete still require the approved delete token itself. */
export async function verifySerialTerminal(
  port: Pick<WindowPort, "stackStatus" | "stackOperation" | "stackHistory">,
  ref: OperationRef,
  removal: boolean,
  tokens: readonly string[],
  deletedStackHistory?: WindowPort["stackHistory"],
) {
  const status = await port.stackStatus(ref);
  if (
    !ref.exact ||
    !ref.token ||
    tokens[0] !== ref.token ||
    !status ||
    !TERMINAL_STACK_STATUS.test(status) ||
    (removal && status !== "DELETE_COMPLETE")
  )
    throw new WindowDiagnostic("Recovery could not confirm a terminal result for the reserved stack operation.");
  const matched = (await port.stackOperation(ref)) === ref.token;
  if (matched && (tokens.length === 1 || (await port.stackHistory?.(ref, tokens)))) return;
  if (!matched && !removal && status === "DELETE_COMPLETE" && (await deletedStackHistory?.(ref, tokens))) return;
  throw new WindowDiagnostic("Recovery could not verify the exact reserved stack operation.");
}
