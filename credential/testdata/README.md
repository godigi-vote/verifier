# `credential/testdata/` — bytes this project did not produce

**One file, and the reason it exists is that everything else in `WalletTest` is self-referential.**

## `rfc9901-sd-jwt-kb.txt`

**An SD-JWT presentation with key binding, in compact form, on one line.** Fetched 2026-11-21 from
the EU Digital Identity Wallet reference library's own test sources:

    https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt/main/src/test/kotlin/eu/europa/ec/eudi/sdjwt/JwsJsonSerializationTest.kt

extracted as the single 1,186-character token beginning
`eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.` — which is **the example from RFC 9901**,
the SD-JWT specification.

**The issuer's public key is published in RFC 9901 Appendix A.5** and is written into `WalletTest`
with that citation:

    {"kty":"EC","crv":"P-256",
     "x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
     "y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}

**The holder's public key is inside the token**, as the `cnf.jwk` claim — which is what key binding
means, and is why no second file is needed.

**WHY THIS FILE IS WORTH MORE THAN ITS SIZE.** `MockAttestor` issues tokens from a key made in the
same process, so the rest of the suite shows only that our verifier accepts what our issuer makes.
**This token was produced by somebody else's implementation, years before this component existed, and
its signature cannot be faked** — if our base64url, our JSON reader, our digest rule, our ES256
verification or our `sd_hash` computation were wrong in any detail, it would not verify. It is the
same role `tally/testdata/sv2022.tsv` plays: *"the only check here whose answer nobody in this
repository produced."*

**What it does NOT establish**: that we read an **EUDI PID** correctly. It carries `typ:
example+sd-jwt`, no `vct`, and discloses `family_name` and `given_name` — attributes
[`../../docs/IDENTITY-REQUEST-SPEC.md`](../../docs/IDENTITY-REQUEST-SPEC.md) §3 forbids us to
request. **`WalletTest` therefore asserts both halves**: with a test policy that declares those two
claims the presentation verifies completely, and **with the real declared list it is refused** — which
is Article 5b(3)'s guard firing on third-party bytes rather than on our own.

## `eudi-dev-pid-sdjwtvc.txt`

**A real EU Digital Identity PID, from the Commission's own development issuer.** Fetched 2026-11-21
from the same library's `PidDevVerificationTest.kt`, as the single 5,653-character line beginning
`eyJ4NWMiOlsi`; md5 `45764fb148809e2311dbdca4efe9b610`.

`typ: vc+sd-jwt`, `vct: urn:eu.europa.ec.eudi:pid:1`, `iss: https://dev.issuer-backend.eudiw.dev`,
23 disclosures, issuance form with no key binding. **Its issuer key is the `x5c` leaf certificate
inside the token, and the test PINS that certificate's SHA-256 fingerprint** —
`1F06B60CEAC6A2B8AA4AC9505B9CC98AB44E1B0F715F8A7C116B6E27784A5DF1` — because believing a key the
token carries about itself would be circular. It expires 2024-12-31, so the test verifies it at a
fixed earlier instant and **also asserts that it is refused after that date.**

**THIS IS THE VECTOR THAT CHANGED THE CODE, and it is the argument for reading real bytes.** Three
things a reader built only against our own mock gets wrong, all found in one sitting:

1. **`_sd_alg` is `sha3-256`**, not `sha-256`. A sha-256-only verifier refuses a real PID outright.
2. **The issuer key arrives as an `x5c` certificate**, not a `cnf` JWK.
3. **`age_equal_or_over` is an OBJECT whose over-18 flag is a separate nested disclosure** named
   `18`. A flat reconstruction puts `18` at the top level, where it means nothing — and where the
   declared-claim check refuses it. **So the component could not have read the one attestation it
   exists to read**, and no amount of testing against our own issuer would have shown it.
