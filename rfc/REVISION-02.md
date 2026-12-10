# Revision -02 working notes

Date: December 4, 2026. Status: **published** (posted December 4, 2026; expires
June 7, 2027). https://datatracker.ietf.org/doc/draft-greicodex-fidex-protocol/02/

Predecessor: revision -01 (September 14, 2026)
https://datatracker.ietf.org/doc/draft-greicodex-fidex-protocol/01/

## Origin of this revision

Owner requirement (December 3-4, 2026): add "Events and Commands" to the protocol.
No written specification of those improvements was found in the workspace
(fidex-* repositories, mft, session notes). The owner then narrowed the scope:
add **events only**, following the **CloudEvents** standard, and publish.

Consequences:

- Commands (request/response messages) are **not** defined. Section 9.1 says so
  explicitly and forbids reading an event as an obligation to act.
- The event design below is new text written for this revision. It is not
  extracted from an existing implementation. No FideX implementation of it exists
  (Appendix F states this).

## Changes in this revision

- New **Section 9, Events** (inserted after Error Handling so that "Sections 2
  through 8" keeps meaning the Core requirements; Security Considerations is now
  Section 10 and IANA Considerations Section 11).
  - 9.1 Event model: events are CloudEvents 1.0 in the JSON Event Format. Optional
    capability; no change to envelope, cryptography, J-MDN structure, or
    `fidex_version` ("1.0").
  - 9.2 **Event Messages**: a FideX message with `document_type`
    `CLOUDEVENTS_JSON` whose JWS payload is exactly one structured-mode JSON
    CloudEvent. Batch format is not allowed (one event, one J-MDN).
    - 9.2.1 attribute profile: `specversion` "1.0"; `source` must be an absolute
      URI; `time` is REQUIRED (stricter than CloudEvents); `type` should be
      reverse-DNS with a version suffix; `org.fidex-protocol.` is reserved.
    - 9.2.2 extension attributes: `fidexmsgid`, `fidexsender`, `fidexreceiver`,
      `fidexdoctype`.
    - 9.2.3 receiver processing: validation, per-partner type acceptance,
      duplicate detection by (authenticated `sender_id`, `source`, `id`),
      at-least-once delivery, no ordering guarantee.
    - 9.2.4 what a J-MDN for an event proves and does not prove.
  - 9.3 Discovery: `CLOUDEVENTS_JSON` in `supported_document_types`; optional
    `events.accepted_types` / `events.published_types` in the AS5 configuration.
    No subscription interface is defined.
  - 9.4 **Protocol Events**: six life-cycle event types
    (`org.fidex-protocol.message.{sent,delivered,failed,received,rejected}.v1`,
    `org.fidex-protocol.receipt.undeliverable.v1`), their attributes and data,
    and delivery (CloudEvents HTTP binding in structured mode for webhooks; by
    agreement as Event Messages to partners, with loop prevention and the rule
    that a Protocol Event is never a receipt).
- Document Type Registry: `CLOUDEVENTS_JSON` added; `CLOUDEVENTS_` prefix reserved.
- J-MDN error codes `INVALID_EVENT` and `UNKNOWN_EVENT_TYPE` (Sections 7.3.4, 8.3,
  schema E.2).
- Section 7.5 (non-FideX participants): webhook notifications about the message
  life cycle SHOULD be Protocol Events; `source` + `id` is the stable event
  identifier that -01 already required.
- Section 10.4 Event Considerations (security).
- Appendix A: Event Message example. Appendix C.4: optional Events capability.
  Appendix E: `events` in the AS5 configuration schema; new E.4 payload schema.
  Appendix G: change log.
- References added: CloudEvents 1.0.2 core and JSON format (normative), RFC 3339,
  RFC 3986 (normative); CloudEvents HTTP binding and Web Hooks (informative).
- Abstract, scope, terminology, glossary, keywords, document identifiers and date
  updated. -00 and -01 artifacts are preserved unchanged.

## Sources checked

CloudEvents text was checked against the v1.0.2 tag of
https://github.com/cloudevents/spec (core `spec.md`, `formats/json-format.md`,
`bindings/http-protocol-binding.md`, `http-webhook.md`): required attributes,
attribute naming rules (lower-case letters and digits, 20 characters
recommended maximum), `application/cloudevents+json`, structured content mode,
the 64 KB forwarding expectation, and the privacy guidance on context
attributes. Release date (February 2022) taken from the GitHub release `ce@v1.0.2`.

## Known limits and open points

- **Wire compatibility with deployed -01 nodes.** A -01 node receiving
  `CLOUDEVENTS_JSON` answers `UNKNOWN_DOCUMENT_TYPE`, as intended. A -01 sender
  that validates J-MDNs strictly against the -01 schema would reject the two new
  error codes, but such a sender does not send events.
- **Routing header is still unauthenticated** (follow-up 1 of REVISION-01).
  `document_type` is therefore an unauthenticated hint; the receiver's parse of
  the signed payload is what establishes that it is an event. Setting a JWS `cty`
  for events was considered and left out so as not to pre-empt follow-up 3.
- **Event type prefix.** `org.fidex-protocol.` follows the `fidex-protocol.org`
  schema `$id` namespace already used since -00. Control of that domain was not
  verified in this revision.
- **No test vectors** for Event Messages; no conformance-suite coverage.
- The follow-up topics 1-6 of REVISION-01.md remain open and were not addressed.
- Companion Markdown specifications and `openapi.yaml` are **not** synchronized
  with -01 or -02.
- No FideX repository (Go node, PHP node, fidexas5, mft, conformance suite) was
  modified.

## Local validation

- `xmllint --noout`: well-formed.
- xml2rfc 3.35.0 (isolated virtual environment; the system launcher is still
  broken): text and HTML generated with no warnings; no text line exceeds 72
  columns; no non-ASCII characters in the text output.
- idnits was **not** run locally (the tool could not be executed in the editing
  session). Datatracker runs idnits during submission; record its result below.

```sh
make -C rfc build XML2RFC='<venv>/bin/xml2rfc --cache=<cache-dir>'
```

## Datatracker submission

December 4, 2026: XML uploaded through the datatracker submission API
(`POST https://datatracker.ietf.org/api/submission`, author login as `user`).
Submission ID: 173677. Status page: https://datatracker.ietf.org/submit/status/173677/

Server-side checks passed:

- idnits 2.17.1 (submission mode): "No nits found". It did not run the full checklist.
- idnits 3.3.0 (submission mode, informational only): 0 errors, 2 warnings, 1 comment.
  Both warnings are inherited from -00/-01 and concern the hand-written
  "Status of This Document" note in the front matter (deprecated `title`
  attribute on `<note>`; boilerplate text that xml2rfc already generates).
  The comment notes that `submissionType="independent"` has no matching stream
  in Datatracker yet. Candidates for cleanup in -03.

State after validation: "Awaiting Approval from Previous Version Authors".
Datatracker sent a confirmation email to the author address, and the author
confirmed from that email.

Outcome, checked December 4, 2026:

- Submission status: **Posted** ("Confirmed and posted submission").
- Datatracker document record: revision 02, 58 pages, posted
  2026-12-04T12:35:36Z, expires 2027-06-07.
- The posted XML at
  https://www.ietf.org/archive/id/draft-greicodex-fidex-protocol-02.xml is
  byte-identical to `draft-greicodex-fidex-protocol-02.xml` in this directory,
  and the posted text has the same content as the local `.txt` output.
