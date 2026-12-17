# Security policy

## Supported versions

Only the latest published release of CxCreditGuard receives security fixes.
Update to it (Settings → Updates, or pull the newest image) before reporting.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository (a private security
advisory). Do not open a public issue for a security problem.

Include what you found, the version (shown on the About page), the steps to
reproduce it and the impact you expect. Synthetic data only, please: never send
real tenant data, tokens or HAR files.

You will get an acknowledgement within five working days. A confirmed issue is
fixed in a new release, and the advisory is published once that release is out.

## How the project checks itself

- Every change runs the backend suite on SQLite and PostgreSQL, the frontend
  type check and build, `pip-audit` and `npm audit`, and builds the images.
- Checkmarx One scans every push (SAST, SCA, containers, secrets, scorecard).
- Base images are pinned by tag and digest; release images and their update
  manifests are signed (ed25519).
- Dependabot proposes dependency and base-image updates weekly.
