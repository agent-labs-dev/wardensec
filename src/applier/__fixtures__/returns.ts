import type { ApplierRequestPorts } from "../request.js";

/** For a suite that signs no return: nothing is read, so a move that could be one is refused. */
export const UNREAD_RETURNS: ApplierRequestPorts["returns"] = {
  facts: () => Promise.resolve(null),
  console: () => Promise.resolve(null),
  installed: () => Promise.resolve(null),
};
