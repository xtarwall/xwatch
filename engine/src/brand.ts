/**
 * Product name — SINGLE SOURCE OF TRUTH.
 *
 * The public product name is Xtarwall. Every user-facing string and every
 * machine-readable public identifier (SARIF categories, the PR-comment marker,
 * the evidence-pack kind) reads its name from here, so a rename is a one-line
 * change and never a scavenger hunt. Do not sprinkle the literal name anywhere
 * else in code or output.
 *
 * The internal repository codename is for internal tooling only: it never appears
 * in public output, and the open-source build leaves it out entirely.
 */
export const PRODUCT_NAME = "Xtarwall"; // final name. Trademark search still pending.
/** Prefix for machine-readable public identifiers (`xtarwall/...`, `<!-- xtarwall:scan -->`, `xtarwall.evidence-pack`). */
export const WIRE_PREFIX = "xtarwall";
export const PRODUCT_TAGLINE = "We report only what we actually broke.";

/** True while the name is unconfirmed — gate any public/branded use on this. */
export const NAME_IS_PROVISIONAL = false;
