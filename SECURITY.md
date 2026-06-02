# Security policy

## Reporting a vulnerability

If you discover a security vulnerability in LOGOS Wallet, **please do not open a public GitHub issue**. Disclosure of an unpatched vulnerability puts every user at risk.

Instead, email the maintainers:

```
security@logosblockchain.com
```

Or, for end-to-end encrypted reports, use the LOGOS Messenger itself with the following recipient RID:

```
SECURITY_DISCLOSURE_RID_HERE
```
(Replace before publishing — generate a dedicated key for security disclosures.)

We will respond within **72 hours** to acknowledge the report, then within **30 days** with a remediation plan.

## What qualifies as a vulnerability

- Cryptographic flaws — incorrect AEAD usage, weak KDFs, signature/verify bypass
- Authentication bypass — sending or receiving messages without proof of identity
- Confidentiality loss — server, network, or proxy reading message content
- Metadata leaks beyond the documented threat model — see [`README.md`](README.md#threat-model)
- Denial-of-service that disables delivery for non-malicious users
- Cross-site / browser-extension attacks bypassing CSP and SRI
- Supply-chain / dependency vulnerabilities affecting shipped builds

## What does NOT qualify

- Loss of a user's seed phrase (this is single-point-of-failure by design; we cannot rescue a lost seed)
- Coerced disclosure ("rubber-hose cryptanalysis")
- Long-term key compromise without Double Ratchet enabled (documented limitation; users opt in)
- Endpoint compromise (malware, malicious extensions) — out of scope
- Phishing of users to malicious clones — please report DNS / domain issues to the registry, not us

## Coordinated disclosure

Once a fix lands, we publish:
1. A patched release on GitHub with a CVE if applicable
2. A `CHANGELOG.md` entry
3. A security advisory via GitHub Security Advisories
4. Credit to the reporter (or anonymous if preferred)

## Bug bounty

We don't currently run a formal bug bounty program. The project is community-funded; we'll do our best to reward serious findings out of project funds. Discuss in the disclosure email.

## Out-of-scope deployments

This security policy covers the **canonical client at `logosblockchain.com`** and the upstream code in this repository. Forks operate at their own risk and should publish their own security contacts.
