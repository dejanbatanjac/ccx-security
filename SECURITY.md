# Security policy

ccx-security is a security tool, so problems in the tool itself matter.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Report it privately through
GitHub's "Report a vulnerability" (Security tab of this repository). Include the version,
your operating system, and steps to reproduce. We aim to respond within 14 days.

## What counts as a vulnerability

- the cage letting a target reach the network, the real HOME, or host sockets;
- the scanner executing code from a scanned extension;
- the plugin skill causing Claude to follow instructions found inside scanned extensions;
- secrets or environment variable values appearing in reports.

A missed detection (a risky extension rated PASS) is a limitation, not a vulnerability;
please report it as a normal issue with a harmless example.
