# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: **Security tab > Report a vulnerability**
(<https://github.com/bagges/vibecheck-agent/security/advisories/new>).

Include what you found, how to reproduce it and which version or commit it affects. You can expect
a first answer within 7 days. This is a side project, so fixes have no fixed deadline, but
vulnerabilities that expose secrets or run scanned code get priority.

## Scope

vibecheck treats scanned repositories as untrusted input. It never executes scanned code, sends
repo text to the model only inside `<untrusted>` tags and gives the model no tools. Reports of
ways around these rules (command or prompt injection, SSRF through a scanned repo, leaking tokens
into reports or logs) are in scope.

## Supported versions

Only the latest commit on `main` is supported.
