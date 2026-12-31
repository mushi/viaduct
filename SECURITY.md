# Security Policy

## Supported Versions

Only the latest version gets security updates: the newest commit on `main`.
Tagged versions are snapshots and are not patched.

| Version                     | Supported          |
| --------------------------- | ------------------ |
| Latest commit on `main`     | :white_check_mark: |
| Other branches              | :x:                |
| Tags (`v0.4.0` and earlier) | :x:                |
| Older commits and forks     | :x:                |

After pulling the latest commit, review the plan and run `terraform apply`.
Some updates only take effect when the server is rebuilt.

## Reporting a Vulnerability

**Please do not open a public issue or pull request for a security problem.** Report it
privately through GitHub:
[Report a vulnerability](https://github.com/mushi/viaduct/security/advisories/new).

Please include:

- the commit you looked at
- the file or component affected
- what an attacker could do, and what access they would need first
- steps to reproduce it, if you have them

Do not share any private details, such as
server addresses, domains, client links, keys and anything that identifies a user, and test
only on servers you own.

### What to expect

This project is maintained in spare time, so these are objectives only:

- **Acknowledgement:** within 7 days.
- **Updates:** at least every 14 days until the report is closed.
- **If it is accepted:** the fix goes to the latest version, and a security advisory is
  published if people running the project need to act. You will be credited if you want to be.
- **If it is declined:** you will get the reason. Some risks have been reviewed and accepted.

Please allow time for a fix before you publish the details.

### Vulnerabilities in other projects

Viaduct installs software such as Xray, Conduit, nginx and Grafana Alloy. Report a flaw in one
of those to its own maintainers. Do report it here if Viaduct configures it unsafely, or still
pins a vulnerable version after a fixed one is available. Pinned versions are checked weekly,
and new releases normally wait 4 days before they are proposed.
