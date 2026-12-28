# Security policy

reseal encrypts data, so a defect in it can expose what its users protect.
Reports of such defects are welcome.

## Reporting a vulnerability

Report a vulnerability in private, through
[GitHub's private vulnerability reporting](https://github.com/moznion/go-reseal/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue
or pull request for it.

A report is most useful when it names:

- the module and the version or commit,
- what an attacker needs (which inputs, which access) and what they gain,
- a way to reproduce it, such as a test or a short program. Use keys made
  for the test only.

The report is answered in the advisory. A fix is developed there in
private and published together with the advisory, which credits the
reporter unless they ask otherwise.

## Supported versions

Fixes are made on the `main` branch and released from it. Earlier
releases receive no separate fixes.

## Scope

In scope are the modules of this repository: the root module, `managed`,
and the modules under `contrib`. Examples of what counts:

- a stored value that decrypts under another key set, scope or generation
  than the one it was encrypted for,
- a real key used for more encryptions than its declared limit, or after
  its deadline,
- key material or plaintext in an error, a log or a notification,
- a statement that the documented schemas should refuse but accept.

Out of scope are properties the design states as accepted, among them:
the length of a plaintext is visible from its stored value; whoever
controls the key ledger, the database or the key management service
controls the keys; a process that keeps running with a wall clock that was
set back does not see deadlines.

## Review status

The library has not been reviewed by independent cryptographers.
