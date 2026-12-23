import { createRequire } from "node:module";

const req = createRequire(import.meta.url);
const pkg = req("../package.json") as { version: string };

export const VERSION: string = pkg.version;
// User-Agent prefix; the run id is appended per session: "wardensec/<ver> run/<run_id>" (1a).
export const USER_AGENT = `wardensec/${VERSION}`;
