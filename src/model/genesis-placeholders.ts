// The chart's placeholder genesis facts (charts/wardensec/values.yaml `genesis.*`), what a hand render carries.

/** An address under a TLD reserved never to resolve (RFC 2606, RFC 6761): `.invalid` and `.localhost`. */
export const PLACEHOLDER_EMAIL = /@([a-z0-9-]+\.)*[a-z0-9-]+\.(invalid|localhost)$/i;
/** The all-zero hash the chart's defaults carry. */
export const PLACEHOLDER_SHA256 = /^0{64}$/;
/** The chart's default release version. */
export const PLACEHOLDER_VERSION = /^0\.0\.0$/;
