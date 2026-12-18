# Security policy

## Reporting a vulnerability

Please report it privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability**. Do not open a public issue.

Include what an attacker can do, the steps to reproduce it, and the version or
commit. You will get an answer as soon as a maintainer has read it.

Only the latest release is supported.

## Scope

tofu claims that a relay which only records traffic cannot read the paths,
headers and bodies of app traffic, and that a visitor reaches the app only
with the link key or from a public IP address that has used it.

In scope: anything that breaks that claim, lets an unauthenticated request
reach the local app, leaks the key, or makes tofu run an unverified
`cloudflared` binary.

Known limits, described in the [README](README.md), are not vulnerabilities:
a relay that changes the scripts it delivers, misreports the visitor address or
alters a key agreement; people who share a remembered public IP address; and
the visibility of hostname, sizes, timing and the path of the first request.
