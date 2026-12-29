# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

Use **Security > Report a vulnerability** on the GitHub repository. If that button is not available, open an issue that only asks for a private contact and leaves out the details.

Include the KeylineAD version (`kad --version`), your operating system, the steps to reproduce, and what an attacker could do. Remove real domain names, hashes and account names from anything you attach.

## Supported versions

Fixes go into the latest release. Please check that the problem still exists there before reporting it.

## What counts

Problems in KeylineAD itself, for example:

- another website or user reaching the local web UI or its API
- code running from imported scan data, or from a report built from it
- credentials or scan data written somewhere they should not be

A wrong or missing finding is a normal bug. Please open a public issue for it, with test data only.
