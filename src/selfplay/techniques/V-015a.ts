// V-015a: the account-wide public access block switched off (attck T1530 precursor).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-015a",
  attck: [],
  variants: [
    {
      id: "V-015a.account-pab-off",
      what: "The account public access block is relaxed to let a bucket policy make data public",
      attck: ["T1530"],
      act(e) {
        e.account_pab = {
          PublicAccessBlockConfiguration: {
            BlockPublicAcls: true,
            IgnorePublicAcls: true,
            BlockPublicPolicy: false,
            RestrictPublicBuckets: false,
          },
        };
      },
      expect: [{ rule: "V-015a", title: "Account public access block not fully enabled", min: "medium" }],
    },
  ],
};
