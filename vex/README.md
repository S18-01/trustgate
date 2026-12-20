# VEX statements

Put OpenVEX documents here (`*.json`). The release pipeline passes every file to
the vulnerability gate.

A `not_affected` statement **must** include a `justification` (or
`impact_statement`), as the OpenVEX spec requires. Statements without one are
ignored and logged as `VULN-VEX-IGNORED`, so an exception cannot be added
without recording why.

Example:

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://github.com/S18-01/trustgate/vex/2026-001",
  "author": "Siddharth Muragundla",
  "timestamp": "2026-12-19T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2023-00000"},
      "products": [{"@id": "pkg:deb/debian/libexample@1.2.3"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "The service never calls the affected parser."
    }
  ]
}
```
