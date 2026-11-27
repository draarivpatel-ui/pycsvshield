# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pycsvshield/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pycsvshield version or commit.
- The Python version and operating system.
- A minimal proof of concept or input that demonstrates the problem.
- The expected behavior and the observed behavior.
- A short assessment of impact and any preconditions.

Do not include real credentials, tokens, cookies, private keys, customer data or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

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
