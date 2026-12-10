# Revision -01 working notes

Date: September 14, 2026. Status: published as revision -01 on September 14, 2026.

The published -00 expires September 17, 2026:
https://datatracker.ietf.org/doc/draft-greicodex-fidex-protocol/

## Changes in this candidate

- Increment document identifiers to -01 and refresh the document date. Preserve -00 artifacts.
- Specify optional `security.supported_encryption_algorithms`, its schema, and deterministic RSA-OAEP-256 preference. Preserve RSA-OAEP as the version 1.0 mandatory baseline and the single-value legacy declaration.
- Require advertised algorithm/key compatibility, reject missing declarations, and prevent failure-triggered algorithm fallback. Refresh capabilities lost across restart.
- Clarify that internal ACKNOWLEDGED-style labels may represent DELIVERED, but on-wire J-MDN status remains DELIVERED or FAILED. A negative receipt is not delivery success.
- Reiterate that signed receipts and mandatory security checks belong to Core conformance.
- Define the existing complete-request-body floor as 10,000,000 octets, including serialization overhead.
- Replace UUID v4 as an example of a 128-bit security token with 16 random octets encoded as hex or unpadded base64url. UUID v4 has 122 random bits.
- Fix documented `make build` and `make txt` commands by adding aliases. Remove the unsupported PDF output claim.

Algorithm definitions were checked against RFC 7518 section 4.3; UUID entropy against RFC 9562 section 5.4. No claim about a NIST SHA-1 retirement deadline is carried over from the implementation ADR.

## Non-FideX participant evidence delivery

User requirement: when a pharmaceutical distributor does not operate FideX,
provide evidence through email, a management portal, or webhooks.

Section 7.5 now defines this optional gateway capability. A service offering it
must provide at least one agreed channel, preserve original signed evidence and
transaction correlation, attribute observations to their actual issuer, and keep
notification, access, and explicit acknowledgment events distinct. External
channel events do not replace a signed J-MDN or prove downstream document acceptance.
Webhook retries use stable event identifiers; destinations and evidence access
require participant authorization. Specific channel payloads and interfaces remain
application contracts, so no new FideX wire format is introduced.

## Implementation evidence and migration impact

- `../fidex-go-node/docs/adr/0003-dual-encryption-algorithm-support.md` and `internal/discovery/as5_config.go`: dual advertisement already exists. This candidate tightens behavior: missing declarations and lost cached capabilities cannot silently default to RSA-OAEP. The implementation needs review against these rules, including JWK `alg` restrictions.
- `../fidex-go-node/CONFORMANCE.md`: receipt reconciliation uses ACKNOWLEDGED in the PHP peer; the suite expects a narrower set of internal labels.
- `../fidex-conformance/README.md`: suite Core coverage omits receipts, despite their existing requirement in draft Appendix C. Passing that subset is not evidence of full draft Core conformance.
- `../mft/pkg/core/fidex/fidex.go`: comments interpret the 10 MB floor as an unencoded payload size. Draft -00 explicitly specifies the complete HTTP body; this candidate makes the units and overhead explicit. A larger implementation limit is not itself a problem.

These repositories were inspected, not modified or re-certified. Companion Markdown specifications and OpenAPI have not yet been synchronized with this working IETF revision.

## Java and C#/.NET implementations

User requirement: complete implementations are also needed in Java and C#/.NET.
Appendix F records these as planned, not available or certified. See
[implementation roadmap](../IMPLEMENTATION-ROADMAP.md) for deliverables and
interoperability acceptance criteria. No implementation code was created as part
of this draft edit.

## Follow-up topics for the next revision

1. **Routing metadata authentication.** The nested JWS signs the business document, not `message_id`, `timestamp`, `receiver_id`, `document_type`, or `receipt_webhook`. A digest beside ciphertext does not authenticate the routing header. Decide a cryptographic binding and version/migration strategy, with tampering test vectors.
2. **Callback and discovery trust.** Define authorized receipt destinations and redirect/address restrictions. Review fetching JWKS from registration-supplied locations. The MFT implementation uses preconfigured partner endpoints rather than trusting message-provided callback URLs.
3. **JOSE content type and payload representation.** The existing `cty: JWT` explanation wrongly attributes a nested-token requirement to RFC 7516 section 4.1.12 (the content type section is 4.1.10). A JWS containing arbitrary business bytes is not necessarily a JWT. Decide the correct content type and migration handling rather than silently changing deployed wire headers.
4. **J-MDN serialization.** Define nested `error_log` ordering, escaping, duplicate-member rejection, and whether verification compares authenticated JSON values or reserialized bytes. Add positive and negative cross-language vectors.
5. **Retries and replay.** Reconcile the timestamp window, unchanged-message retries, replay-cache lifetime, and conflicting content under the same ID; scope deduplication to authenticated partner identity.
6. **Synchronization and validation.** Apply accepted changes to companion specifications/OpenAPI, align the conformance suite, run interoperability checks, and run IETF idnits before submission. Recheck the publication date on the submission day.

## Local validation

XML well-formedness and xml2rfc 3.34.1 schema/preptool processing pass; text and HTML are generated. This does not establish protocol interoperability or IETF acceptance.

The system xml2rfc launcher is broken (missing Python package). A temporary isolated environment was installed for this build:

```sh
make -C rfc build XML2RFC='/tmp/fidex-rfc-venv/bin/xml2rfc --cache=/tmp/fidex-rfc-cache'
```

## Datatracker upload

September 14, 2026: XML uploaded under the authenticated author account.
Submission ID: 169022. Awaiting server validation and final submission steps;
this upload alone does not confirm publication or renewal.

Datatracker completed submission validation successfully. Its idnits 2.17.1
submission-mode report says "No nits found"; it did not run the full checklist.
Author details prepared; Post submission has not been clicked.

## Publication confirmed

September 14, 2026: after author confirmation, Post submission completed.
Datatracker reports "Submission status: Posted" and "New version accepted"
for revision 01, submission 169022.

Published document: https://datatracker.ietf.org/doc/draft-greicodex-fidex-protocol/01/

The generated revision expires March 18, 2027. Earlier pending-status entries
above describe the upload history and are superseded by this confirmation.
