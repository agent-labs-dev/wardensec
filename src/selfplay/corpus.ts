// The self-play corpus: every technique and benign generator, listed by hand. The list is closed, as the image's assets
// are (tools/copy-assets.ts): `warden selfplay --verify` replays exactly what the release was scored on, never
// whatever files happen to sit beside it.
import { generator as b_cloud_ranges } from "./benign/cloud-ranges.js";
import { generator as b_deployer } from "./benign/deployer.js";
import { generator as b_egress_on_blocklist } from "./benign/egress-on-blocklist.js";
import { generator as b_eks_token_review } from "./benign/eks-token-review.js";
import { generator as b_enclave_host } from "./benign/enclave-host.js";
import { generator as b_gitops_apply } from "./benign/gitops-apply.js";
import { generator as b_service_linked } from "./benign/service-linked.js";
import { generator as b_session_token } from "./benign/session-token.js";
import type { BenignGenerator, Technique } from "./play.js";
import { technique as t_V_001 } from "./techniques/V-001.js";
import { technique as t_V_002 } from "./techniques/V-002.js";
import { technique as t_V_003 } from "./techniques/V-003.js";
import { technique as t_V_004 } from "./techniques/V-004.js";
import { technique as t_V_006 } from "./techniques/V-006.js";
import { technique as t_V_008 } from "./techniques/V-008.js";
import { technique as t_V_009 } from "./techniques/V-009.js";
import { technique as t_V_010 } from "./techniques/V-010.js";
import { technique as t_V_011 } from "./techniques/V-011.js";
import { technique as t_V_011a } from "./techniques/V-011a.js";
import { technique as t_V_012 } from "./techniques/V-012.js";
import { technique as t_V_013 } from "./techniques/V-013.js";
import { technique as t_V_013a } from "./techniques/V-013a.js";
import { technique as t_V_014 } from "./techniques/V-014.js";
import { technique as t_V_014a } from "./techniques/V-014a.js";
import { technique as t_V_014b } from "./techniques/V-014b.js";
import { technique as t_V_015 } from "./techniques/V-015.js";
import { technique as t_V_015a } from "./techniques/V-015a.js";
import { technique as t_V_016 } from "./techniques/V-016.js";
import { technique as t_V_017 } from "./techniques/V-017.js";
import { technique as t_V_017a } from "./techniques/V-017a.js";
import { technique as t_V_018 } from "./techniques/V-018.js";
import { technique as t_V_019 } from "./techniques/V-019.js";
import { technique as t_V_020 } from "./techniques/V-020.js";
import { technique as t_V_021 } from "./techniques/V-021.js";
import { technique as t_V_022 } from "./techniques/V-022.js";
import { technique as t_V_023 } from "./techniques/V-023.js";
import { technique as t_V_024 } from "./techniques/V-024.js";
import { technique as t_V_025 } from "./techniques/V-025.js";
import { technique as t_V_026 } from "./techniques/V-026.js";
import { technique as t_V_027 } from "./techniques/V-027.js";
import { technique as t_V_028 } from "./techniques/V-028.js";
import { technique as t_V_029 } from "./techniques/V-029.js";
import { technique as t_V_030 } from "./techniques/V-030.js";
import { technique as t_V_031 } from "./techniques/V-031.js";
import { technique as t_V_032 } from "./techniques/V-032.js";
import { technique as t_V_033 } from "./techniques/V-033.js";
import { technique as t_V_034 } from "./techniques/V-034.js";
import { technique as t_V_035 } from "./techniques/V-035.js";
import { technique as t_V_036 } from "./techniques/V-036.js";
import { technique as t_V_037 } from "./techniques/V-037.js";
import { technique as t_V_038 } from "./techniques/V-038.js";
import { technique as t_V_040 } from "./techniques/V-040.js";
import { technique as t_V_041 } from "./techniques/V-041.js";
import { technique as t_V_043 } from "./techniques/V-043.js";
import { technique as t_V_044 } from "./techniques/V-044.js";
import { technique as t_V_045 } from "./techniques/V-045.js";
import { technique as t_V_046 } from "./techniques/V-046.js";
import { technique as t_V_047 } from "./techniques/V-047.js";
import { technique as t_V_048 } from "./techniques/V-048.js";
import { technique as t_V_049 } from "./techniques/V-049.js";
import { technique as t_V_050 } from "./techniques/V-050.js";
import { technique as t_V_051 } from "./techniques/V-051.js";
import { technique as t_V_052 } from "./techniques/V-052.js";
import { technique as t_V_100 } from "./techniques/V-100.js";

export const TECHNIQUES: readonly Technique[] = [
  t_V_001,
  t_V_002,
  t_V_003,
  t_V_004,
  t_V_006,
  t_V_008,
  t_V_009,
  t_V_010,
  t_V_011,
  t_V_011a,
  t_V_012,
  t_V_013,
  t_V_013a,
  t_V_014,
  t_V_014a,
  t_V_014b,
  t_V_015,
  t_V_015a,
  t_V_016,
  t_V_017,
  t_V_017a,
  t_V_018,
  t_V_019,
  t_V_020,
  t_V_021,
  t_V_022,
  t_V_023,
  t_V_024,
  t_V_025,
  t_V_026,
  t_V_027,
  t_V_028,
  t_V_029,
  t_V_030,
  t_V_031,
  t_V_032,
  t_V_033,
  t_V_034,
  t_V_035,
  t_V_036,
  t_V_037,
  t_V_038,
  t_V_040,
  t_V_041,
  t_V_043,
  t_V_044,
  t_V_045,
  t_V_046,
  t_V_047,
  t_V_048,
  t_V_049,
  t_V_050,
  t_V_051,
  t_V_052,
  t_V_100,
];

export const BENIGN: readonly BenignGenerator[] = [
  b_cloud_ranges,
  b_deployer,
  b_egress_on_blocklist,
  b_eks_token_review,
  b_enclave_host,
  b_gitops_apply,
  b_service_linked,
  b_session_token,
];

// Rules with no technique, and why: a rule here is not an adversary's behaviour to replay.
export const OUT_OF_SCOPE: Readonly<Record<string, string>> = {
  "V-019a":
    "grades another sensor's findings beside Warden's (GuardDuty parity); there is no adversary act to replay, only a third-party verdict",
};
