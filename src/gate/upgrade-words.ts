import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";

/** The install service cannot name the release a person moves to, so its upgrade instructions carry placeholders. */
export const UPGRADE_RESUME = releaseCommand("upgrade", undefined, [], "<release>");
export const EDGE_UNVERIFIED = `The console load balancer and target groups or its durable pending record could not be verified. Run \`${UPGRADE_RESUME}\` to resume. ${ROOT_TRUST_HINT}`;
export const EDGE_READBACK_UNAVAILABLE = `The console traffic readback is unavailable. Run \`${UPGRADE_RESUME}\` to resume. ${ROOT_TRUST_HINT}`;
export const ARCHIVE_BY_APPLIER = `The protected Gate archive is deployed by the signed applier. Run \`${UPGRADE_RESUME}\`. ${ROOT_TRUST_HINT}`;
export const HUB_UPDATE_PENDING = `Review and apply the signed hub update with \`${UPGRADE_RESUME}\`. ${ROOT_TRUST_HINT}`;
