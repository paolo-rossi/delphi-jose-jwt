# Security Policy

## Supported versions

Security fixes are released for the latest minor version of the current major release.

| Version | Supported |
| ------- | --------- |
| 4.x (latest minor) | :white_check_mark: |
| older 4.x minors | :x: (upgrade to the latest 4.x) |
| < 4.0 | :x: |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions or pull
requests.**

Report them privately through GitHub's private vulnerability reporting:
[**Report a vulnerability**](https://github.com/paolo-rossi/delphi-jose-jwt/security/advisories/new)
(Security tab → Advisories → *Report a vulnerability*).

Please include as much of the following as you can:

- the affected version or commit
- the affected component (unit, class or method) and the provider stack in use (Default/OpenSSL,
  TaurusTLS, CryptoLib)
- a description of the issue and its impact
- steps to reproduce: a minimal Delphi snippet, token or key material that triggers it
- any suggested fix or mitigation

## What to expect

- An acknowledgement of your report within **7 days**.
- An initial assessment (confirmed, needs more information, or not a vulnerability) within
  **14 days**.
- For confirmed issues, a fix developed privately and released as a patch version, together with a
  [GitHub Security Advisory](https://github.com/paolo-rossi/delphi-jose-jwt/security/advisories)
  and, where appropriate, a CVE requested through GitHub.
- Credit in the advisory and the release notes, unless you prefer to stay anonymous.

This is a volunteer-maintained project, so timelines are best effort. Please keep the details
confidential until the fix is released and the advisory is published, and coordinate the
disclosure date with the maintainer.

## Scope

In scope: the library sources under `Source/` (JWS, JWE, JWK, JWT claims and the consumer
validation pipeline, and the provider stacks).

Generally out of scope:

- keys and certificates under `Tests/Keys` and `Samples/Keys`: they are public test fixtures, not
  secrets
- the sample applications under `Samples/`
- vulnerabilities in third-party dependencies (OpenSSL, Indy, TaurusTLS, CryptoLib4Pascal): please
  report those upstream, but do tell us if the library uses them in an unsafe way
- behaviour an application explicitly opts into, such as `SetSkipVerificationKeyValidation`,
  `SetSkipSignatureVerification` or `SetDisableRequireSignature`

## Secure usage

Most JWT vulnerabilities come from configuration, not code. See [Docs/security.md](Docs/security.md);
in particular, always restrict the accepted algorithms with `SetExpectedAlgorithms`.
