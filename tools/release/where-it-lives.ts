import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { regionalPriceSource } from "../../src/footprint/list-prices.js";
import { whereItLives } from "../../src/footprint/where.js";
import { REGION_PRICE_RULE } from "../../src/model/capabilities.js";
import { canonicalJson, type Json } from "../../src/release/canon.js";

import { bindCatalogue, CatalogueFile } from "../../src/setup/catalogue.js";
import { catalogueFor, type HostingKind } from "../../src/setup/hosting-view.js";
import { installPrices } from "../../src/setup/walk.js";
import { buildCatalogue } from "../acts/index.js";
import { QUOTE_PLACE } from "../acts/pricing.js";
import { ROOT } from "../plan.js";

export const WHERE_FILE = "where-it-lives.json";

export function whereItLivesFile(hosting?: "ecs", root = ROOT) {
  const { region } = QUOTE_PLACE;
  const bound = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "unreleased", root })), QUOTE_PLACE);
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  const quote = (kind: HostingKind) => {
    const { watch, withDefend } = installPrices(
      catalogueFor(bound.catalogue, kind, "elsewhere", kind === "eks", region),
    );
    return { watch, with_defend: withDefend };
  };
  return {
    v: 4,
    where: whereItLives(undefined, hosting),
    cost: {
      basis: REGION_PRICE_RULE,
      example: {
        region,
        basis: `Standard footprint in one account with a new DNS zone. Embedded EKS reuses shared endpoints. ${regionalPriceSource(region)}`,
        eks: quote("eks"),
        ecs: quote("ecs"),
      },
    },
  } as const;
}

export function whereItLivesBytes(root = ROOT): Buffer {
  return Buffer.from(`${canonicalJson(whereItLivesFile(undefined, root) as unknown as Json)}\n`, "utf8");
}

export function writeWhereItLives(out: string): Buffer {
  const b = whereItLivesBytes();
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, WHERE_FILE), b);
  return b;
}
