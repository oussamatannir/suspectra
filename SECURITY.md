# Security

Suspectra opens code that may be hostile, so a hole in Suspectra itself matters. What it defends against, and
which test holds each rule in place, is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Reporting a problem

Please report it privately, not in a public issue: on this repository's page, open **Security** and choose
**Report a vulnerability**. Describe what an attacker could do and how to repeat it. A small example skill or
app helps a lot; please use made-up data and addresses such as `evil.example`.

Worth reporting, for example:

- a script leaves the sealed box, or reaches the real internet or a real file
- sparring reaches anything other than the app it started
- a skill makes Suspectra show "nothing found" for a part it did not check
- scanned text runs as code in the terminal or in the HTML report

An attack that Suspectra simply does not recognise is a normal issue, and very welcome.

## Supported versions

Only the newest version gets fixes.
