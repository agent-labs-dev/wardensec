# Technique map

> Synthetic and offline: the build-time adversary and benign corpus replayed through the full pipeline over a synthetic estate. Not a measurement of any real estate.

Generated from the self-play score (wardensec-selfplay 1). Do not edit by hand.

Each row is a rule family's self-play technique: its status over the build-time corpus and the recall band of
its variants. The signed release carries the full map as `techniques.json`, and `warden selfplay --verify`
replays the corpus inside the installed image to check those bands offline.

Share of synthetic variants detected, grouped into percentage ranges.
A band is shown for at least 3 variants.

| Technique | ATT&CK | Status | Variants | Recall band |
|---|---|---|---:|---|
| V-001 | - | detected | 1 | - |
| V-002 | - | detected | 1 | - |
| V-003 | T1136.003, T1098 | detected | 1 | - |
| V-004 | T1098.001 | detected | 1 | - |
| V-005 | - | not detected | 0 | - |
| V-006 | - | detected | 4 | 100% |
| V-007 | - | not detected | 0 | - |
| V-008 | T1537 | detected | 1 | - |
| V-009 | - | detected | 1 | - |
| V-010 | - | detected | 1 | - |
| V-011 | - | detected | 3 | 100% |
| V-011a | - | detected | 1 | - |
| V-012 | - | detected | 2 | - |
| V-013 | - | detected | 1 | - |
| V-013a | T1552.005 | detected | 1 | - |
| V-014 | - | detected | 1 | - |
| V-014a | - | detected | 1 | - |
| V-014b | - | detected | 1 | - |
| V-015 | - | detected | 1 | - |
| V-015a | - | detected | 1 | - |
| V-016 | - | detected | 1 | - |
| V-017 | - | detected | 1 | - |
| V-017a | - | detected | 1 | - |
| V-018 | - | detected | 4 | 100% |
| V-019 | - | detected | 1 | - |
| V-019a | - | out of scope | 0 | - |
| V-020 | T1078.004, T1136.003 | detected | 3 | 100% |
| V-020a | T1078.004, T1136.003 | not detected | 0 | - |
| V-021 | - | detected | 1 | - |
| V-022 | - | detected | 1 | - |
| V-023 | - | detected | 2 | - |
| V-024 | - | detected | 1 | - |
| V-025 | - | detected | 1 | - |
| V-026 | - | detected | 1 | - |
| V-027 | - | detected | 1 | - |
| V-028 | - | detected | 3 | 100% |
| V-029 | - | detected | 1 | - |
| V-030 | - | detected | 2 | - |
| V-031 | - | detected | 3 | 100% |
| V-032 | - | detected | 1 | - |
| V-033 | - | detected | 3 | 100% |
| V-034 | - | detected | 2 | - |
| V-035 | - | detected | 2 | - |
| V-036 | - | detected | 2 | - |
| V-037 | - | detected | 3 | 100% |
| V-038 | - | detected | 4 | 100% |
| V-040 | - | detected | 4 | 100% |
| V-041 | - | detected | 1 | - |
| V-043 | T1078 | detected | 1 | - |
| V-044 | - | detected | 1 | - |
| V-045 | T1552, T1078.004 | detected | 2 | - |
| V-046 | T1190, T1210 | detected | 2 | - |
| V-047 | T1190, T1195.002, T1068 | detected | 3 | 100% |
| V-048 | T1190, T1195 | detected | 2 | - |
| V-049 | T1190, T1068 | detected | 2 | - |
| V-050 | T1562.001, T1190 | detected | 2 | - |
| V-051 | - | detected | 2 | - |
| V-052 | - | detected | 1 | - |
| V-100 | - | detected | 3 | 100% |
