import { IntentSigner } from "../../console/intent.js";
import { signerPage } from "../page.js";
import { openPage, type SignerTab, testAuthenticator } from "./browser.js";

export const HOST = "sign.wardensec.example.com";
export const CONSOLE = "https://wardensec.example.com";
export const keeper = testAuthenticator("", HOST);
const CRED = [{ id: keeper.credential.id, key_class: "device_bound" }];
export const FACTS = { install_sha256: "a".repeat(64), signer_key_class: "device_bound" };
export const INTENT = new IntentSigner(Buffer.alloc(32, 3)).issue(
  "sub-alice",
  "defend:plan-sign",
  Date.parse("2026-10-19T03:01:00Z"),
);

// The signer serves one instance, and a plan is for one: by default the page is served for the plan's own instance.
export function open(
  text: string,
  o: Record<string, unknown> = {},
  get?: (x: unknown) => Promise<unknown>,
  served: { instanceId?: string; installSha256?: string } = {},
): SignerTab {
  const planned = (() => {
    try {
      return JSON.parse(text) as { plan_id?: string; instance_id?: string };
    } catch {
      return {};
    }
  })();
  const html = signerPage({
    page: "warrant",
    nonce: "bm9uY2U=",
    consoleOrigin: CONSOLE,
    instanceId: served.instanceId ?? (typeof planned.instance_id === "string" ? planned.instance_id : "prod"),
    signingHostname: HOST,
    ...(served.installSha256 === undefined ? {} : { installSha256: served.installSha256 }),
  });
  const plan = typeof planned.plan_id === "string" ? planned.plan_id : "x";
  const link = {
    v: 2,
    body: text,
    facts: FACTS,
    credentials: CRED,
    return: `/defend/plans/${plan}/sign`,
    intent: INTENT,
    ...o,
  };
  return openPage(html, {
    hash: Buffer.from(JSON.stringify(link)).toString("base64url"),
    hostname: HOST,
    ...(get === undefined ? {} : { get }),
  });
}
export async function settled(tab: SignerTab): Promise<void> {
  await tab.until(
    "the plan or a refusal",
    () => tab.root.all("section").length > 0 || tab.lede.className.includes("error"),
  );
}
export const linesOf = (tab: SignerTab): string[] =>
  tab.root
    .all("p")
    .filter((p) => p.className.split(" ").includes("plan-line"))
    .map((p) => p.textContent);
export const refused = (tab: SignerTab): boolean => tab.lede.className.includes("error");
