# FideX AS5 Protocol — IETF Internet-Draft

This directory contains the IETF Internet-Draft for the FideX Protocol (AS5), formatted in
[RFCXML v3](https://authors.ietf.org/en/rfcxml-vocabulary) for processing with
[`xml2rfc`](https://xml2rfc.tools.ietf.org/).

## Documents

| File | Title | Status |
|------|-------|--------|
| `draft-greicodex-fidex-protocol-02.xml` | FideX Application Statement 5 (AS5) Protocol | Published I-D (current revision) |
| `draft-greicodex-fidex-protocol-01.xml` | FideX Application Statement 5 (AS5) Protocol | Published I-D (replaced by -02) |

Revision `-02` was published on December 4, 2026 and expires June 7, 2027. It
adds the optional event capability based on CloudEvents 1.0. The submission
record is in [REVISION-02.md](REVISION-02.md).

Revision `-01` was published on September 14, 2026.
The `-00` and `-01` sources and outputs are retained unchanged. See the
[published draft](https://datatracker.ietf.org/doc/draft-greicodex-fidex-protocol/)
and the revision notes ([-01](REVISION-01.md), [-02](REVISION-02.md)) for changes
and follow-up work.

## Prerequisites

Install `xml2rfc` (Python-based tool):

```bash
pip install xml2rfc
# or
pip3 install xml2rfc
```

Install `xmllint` for schema validation:

```bash
# Debian/Ubuntu
sudo apt install libxml2-utils

# macOS
brew install libxml2
```

## Building

```bash
# Build all output formats (text + HTML)
make build

# Build only HTML
make html

# Build only plain text
make txt

# Validate XML well-formedness
make validate

# Clean generated files
make clean
```

## Output Files

After running `make build`, the following files are generated:

| File | Description |
|------|-------------|
| `draft-greicodex-fidex-protocol-02.txt` | Plain text (IETF canonical format) |
| `draft-greicodex-fidex-protocol-02.html` | HTML with navigation |

## IETF Submission

To submit as an Internet-Draft:

1. Build and validate: `make build`
2. Submit at: https://datatracker.ietf.org/submit/
3. The `docName` in the XML must match the filename without `.xml`

## Document Naming Convention

IETF Internet-Drafts follow the pattern:

```
draft-{author/org}-{topic}-{version}.xml
```

- `greicodex` — Individual submitter organization
- `fidex-protocol` — The protocol name
- `00` — Initial published revision
- `01` — Published revision dated September 14, 2026
- `02` — Published revision dated December 4, 2026 (events based on CloudEvents)

## References

- [RFCXML Vocabulary](https://authors.ietf.org/en/rfcxml-vocabulary)
- [xml2rfc Documentation](https://xml2rfc.tools.ietf.org/)
- [IETF Internet-Draft Submission](https://datatracker.ietf.org/submit/)
- [RFC 7991 — RFCXML Format](https://www.rfc-editor.org/rfc/rfc7991)
- [FideX Normative Specification](../fidex-protocol-specification.md)
