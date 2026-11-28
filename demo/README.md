# Xtarwall public demo — see a real proof in five minutes

A self-contained, re-runnable slice of the Xtarwall benchmark. It ships one deliberately **fictional**
vulnerable app (Nimbus Notes) and runs **10 attacks** across the four leak families XWatch is built for, plus
**17 safe controls**. Every attack is proven by running it; every safe control stays silent. **No exploit, no
alert.**

## Run it

```
node --experimental-strip-types demo/run.ts
```

Expected: `10 of 10 attacks proven by execution · 0 false alarms on 17 safe controls` → `PASS`.
A fresh copy of the app is booted for each case, so the result is deterministic. $0, offline, no keys.

## The four leak families (2–3 attacks each)
- **Free credits** — a bogus voucher paid out (grant-before-verify), a coupon that stacks, a refund of someone
  else's order.
- **Browser-only quota** — a client-supplied counter trusted past the free limit; an unauthenticated quota reset.
- **Open AI endpoint** — the model proxy reachable with no auth, and a forged key accepted — both billed to the
  company.
- **Cross-tenant data** — another tenant's usage, another tenant's export, and a tenant picked from a spoofable
  header.

Each flaw ships next to its **correct sibling** (`…-safe`). The 17 safe controls are those correct siblings plus
ordinary benign traffic. The point is that the scanner fires on the flaw and stays silent on the correct version
and on normal use — that is what "0 false positives by construction" means.

## What this is and is not
- **Is:** a teaching target and a public, re-runnable proof. Nimbus Notes is fictional — not a real product or
  company. The attacks only work against the bundled app.
- **Is not:** the full engine. It ships none of the private proof library and no proof emitters for real targets.
  The signed-ledger verifier and the full recipe set are not part of this demo.

## Files
- `nimbus-app.ts` — the fictional vulnerable app (node:http, zero dependencies), each flaw beside its safe sibling.
- `demo-cases.ts` — the 10 attacks + 17 safe controls as plain in-process HTTP exchanges.
- `run.ts` — boots a fresh app per case, scores TP/FP/FN/TN, prints the card, exits non-zero on any failure.

## Status
Built and passing in the 4.8 lane (ATK-DEMO). Public release ships with the open XWatch package (OSS-2) and waits
on Bhawesh's go; the website's "run it yourself" link points here once it's published.
