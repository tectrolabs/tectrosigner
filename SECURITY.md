# Security policy

## Reporting a vulnerability

Please report a vulnerability by email to <contact@tectrolabs.com>. Do not open a public issue, a pull request or a discussion for it, because that would show the problem to everybody before it is fixed.

Please include:

- what you found and why you think it is a security problem,
- the version or the commit that you tested (`tsigner -V` prints the version),
- the steps to reproduce it, with the operating system and the compiler or the build options if they matter,
- how we can reach you.

Please do not send a real PIN, reset code or device key file. Made-up values are enough to show a problem.

## Scope

This policy covers the host software in this repository: the library (`libtectrosigner`), the `tsigner` tool and the PKCS#11 module. Reports about the TectroSigner PQ device itself are welcome at the same address.

## Supported versions

Only the latest commit on the `main` branch is supported. A fix is made there, and older commits do not get a separate fix.

## What to expect

We will acknowledge your report and keep you informed while we look at it and fix it. We do not promise a fixed number of days. Please give us the time to fix the problem before you make it public, and tell us if you plan to publish.

## Bounty

We do not offer a bounty.
