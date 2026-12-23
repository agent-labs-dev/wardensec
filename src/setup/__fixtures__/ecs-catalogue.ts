import { buildCatalogue } from "../../../tools/acts/index.js";

// Both ECS journeys use this release. Bind a fresh copy for each fake account.
export const ecsReleaseCatalogue = buildCatalogue({ release: "v1.4.2" });
