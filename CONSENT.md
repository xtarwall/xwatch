# Consent and rules of engagement

XWatch is consent-first. It is passive by default, and it runs an active test only when you have set up all three
switches described in the README for one named target. Use it only on code and systems you own or are authorized
in writing to test.

## Before any active test
1. **Written authorization.** A verbal "go ahead" is not enough.
2. **Explicit scope.** List what is in and what is out (third-party CDNs, APIs and payment providers are out unless named).
3. **A time window** for testing.
4. **Destructive tests are opt-in only**, on a staging copy, with a backup the owner has confirmed.
5. **Deconfliction.** A contact the owner's defenders can reach to confirm the activity is authorized.
6. **Data handling.** Prove access with a marked sample; do not copy real datasets.
7. **No persistence.** Remove any proof-of-concept access when you are done.

## Authorization template (adapt it with a lawyer for real engagements)

```
AUTHORIZATION FOR SECURITY TESTING

Owner: ____________________   Authorized by (name/title): ____________________
Tester: ___________________   Date: __________  Window: ______ to ______

IN SCOPE (domains / IPs / apps):
  - ____________________________________________

OUT OF SCOPE (explicitly excluded):
  - ____________________________________________

Permissions:
  [ ] Passive review   [ ] Active testing on an ephemeral copy   [ ] Data-access proof (marked sample)

Backup confirmed by owner: [ ] Yes   Emergency contact: ____________________

Signatures:  Owner ____________________    Tester ____________________
```

Keep the signed copy out of version control. You are responsible for the legality of every test you run.
