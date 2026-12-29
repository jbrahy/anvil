# Governance

Anvil is an open source project under the Apache License 2.0. This document says who decides what, and
how that can change.

## Current model

Anvil has one maintainer, John Brahy ([@jbrahy](https://github.com/jbrahy)), who owns the repository,
makes releases and has the final say on design and scope. This is stated plainly because it is true
today, not because it is the goal.

## How decisions are made

- **Bugs and small changes:** open an issue or a pull request. The maintainer reviews and merges.
- **Features and behavior changes:** open an issue first and describe the problem. Larger changes get a
  written design before any code is merged.
- **Security-sensitive changes** (config defaults, rate limits, certificates and ACME, payments, the
  sandbox) are checked against the project's settled design decisions and need an explicit written
  reason. A widening of the sandbox is always its own commit.
- Project priorities, in order: correct and safe, general-purpose, operable, fast. When two of these
  conflict, the earlier one wins.

## Contributions

Contributions are welcome under the Apache License 2.0. A change must pass `scripts/check.sh` (format,
lints, tests, dependency audit). Contributors keep the copyright on their work.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The maintainer triages
reports, prepares the fix and publishes the advisory. Only the latest release is supported.

## Releases

The maintainer tags and publishes releases. A release is made only from a commit that passes the full
check.

## Becoming a maintainer

Anyone with a record of sustained, high-quality contributions and reviews may be invited to become a
maintainer, with commit access and a share in these decisions. When there is more than one maintainer,
decisions are made by consensus among them, and this document will be updated to describe how
disagreements are settled.

## Funding

Funding needs and channels are published in [funding.json](funding.json). Money received for the project
is spent on the work named there, and funded work is reported publicly in this repository.

## Changes to this document

Changes are proposed by pull request and decided by the maintainer or maintainers.
