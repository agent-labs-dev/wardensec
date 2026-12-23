import { assertShippedProfile } from "./profile-receipt.js";

const [tree, ...extra] = process.argv.slice(2);
if (!tree || extra.length) throw new Error("Usage: assert-shipped-profile.ts <release-tree>");
assertShippedProfile(tree);
