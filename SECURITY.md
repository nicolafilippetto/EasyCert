# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
(**Security → Report a vulnerability** on this repository). Include the affected version, the
component (core, portal, agent, acme-dns image) and steps to reproduce.

You will get an acknowledgement within a few days. Fixes are released as new versions; agents update
themselves when the server is upgraded.

## Supported versions

Only the latest release receives security fixes.

## Design

The threat model and the security design are described in [docs/security.md](docs/security.md).
