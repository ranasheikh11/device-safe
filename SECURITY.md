# Security policy

## Reporting a vulnerability

If you find a way to make repo-shield execute repository content, miss a malware technique,
or otherwise put users at risk, please report it **privately** via GitHub:
**Security → Report a vulnerability** on this repository. Please do not open a public issue.

## Design principles

- **Zero runtime dependencies.** Only Node.js built-ins are used, so there is no third-party supply chain.
- **No install scripts.** `package.json` has no `preinstall`/`postinstall`/`prepare`.
- **Repository content is only read, never executed.** No `eval`, no `require`/`import` of scanned
  files, every git call uses an argument array (no shell strings).
- **Repository-provided configuration is never trusted.** There is no ignore/allow file a repo can
  ship to silence repo-shield.
- **Untrusted text is sanitised before printing** (ANSI escapes, control and bidi characters removed).
