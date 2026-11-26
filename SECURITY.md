# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | yes |
| earlier | not released |

Security fixes are applied to the latest 1.0.x release. There are no other
maintained branches.

## Reporting a vulnerability

Do not open a public issue for a suspected bypass, crash, or resource
exhaustion problem.

Use the private security advisory feature of the repository host:

1. Open the repository page.
2. Choose the Security tab.
3. Choose "Report a vulnerability".
4. Include the version, the exact payload, the expected result, and the
   observed result.

If private advisories are unavailable, contact the maintainers through the
repository's private maintainer channel and ask for a secure exchange
method. Do not include exploit details in a public discussion.

Helpful reports include:

- The input value or CSV document that triggers the problem
- The Python version and operating system
- Whether the issue is in `sanitize_cell`, a writer, the header policy, or
  `inspect_csv`
- A minimal reproduction that does not contain real personal data
- Any suspected spreadsheet application and version that executes the value

## Scope

In scope:

- Failure to neutralize a formula or DDE trigger in a cell
- Failure to skip a hidden prefix before a trigger
- Failure to detect a trigger at the start of an embedded line
- A negative number preservation bug that leaves an expression executable
- Header policy bypasses, including prototype pollution style names
- Bypasses of the writer wrappers that produce executable output
- Resource bounds that can be exceeded without raising `CsvShieldLimitError`
- Unexpected code execution, file access, or network access during import or
  sanitization

Out of scope:

- Missing support for binary spreadsheet formats such as XLSX, XLS, and ODS
- Vulnerabilities in Excel, Google Sheets, LibreOffice Calc, or any other
  spreadsheet application
- Downstream applications that strip the leading apostrophe before display
- CSV parser behavior outside the documented `inspect_csv` bounds
- Denial of service caused by loading an unbounded file into memory before
  calling the library
- Social engineering, spam, or physical access

## Response expectations

Maintainers aim to acknowledge a complete private report within 7 days and
to provide a remediation plan or a reasoned rejection within 30 days. These
are targets, not contractual commitments.

## Disclosure

Please allow a coordinated disclosure window of 90 days from acknowledgment,
or sooner if a fix and advisory are ready. Credit is offered to reporters who
want it. There is no bug bounty program.

## Safe harbor

Good faith security research that follows this policy, avoids privacy
violations, avoids service disruption, and tests only systems you own or are
authorized to test will not be pursued by the maintainers.

## Hardening guidance for users

- Sanitize at export time, not only at ingest time.
- Apply an upload size limit in your web framework before calling
  `inspect_csv`.
- Keep an allowlist of expected headers for high value exports.
- Review exported files in the spreadsheet application you actually use.
- Treat the leading apostrophe as a data change. If a downstream consumer
  needs the exact original text, store the raw value separately and sanitize
  only the export representation.
