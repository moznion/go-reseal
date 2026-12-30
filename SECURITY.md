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

## Dependencies

Every module of this repository is checked with `govulncheck`, on each of
the two Go releases that receive security fixes, when the code changes and
once a day. A pull request that adds a dependency with a known
vulnerability fails. Dependabot proposes updates of the modules and of the
actions of the workflows, which are pinned to commits.

The standard library provides the cryptography of reseal. Build with a Go
release that receives security fixes, at its latest patch release.

## Releases

A release is published by the `Release` workflow from a tag on `main`:
`v1.2.3` for the root module, `contrib/awskms/v1.2.3` for the module in
`contrib/awskms`.

The root module is released with [tagpr](https://github.com/Songmu/tagpr).
The `tagpr` workflow keeps a pull request open that proposes the next
version and updates `CHANGELOG.md`. A maintainer merges it to release; the
merged commit is then tagged and published. The next version is a patch
release, unless the pull request has the label `tagpr:minor` or
`tagpr:major`. A pull request with the label `minor` or `major` that is
merged before the release adds the corresponding one. A maintainer tags the
modules under `contrib` by hand.

A release holds

- the source of the module (`.tar.gz`),
- its SBOM in CycloneDX format (`.cdx.json`), which lists the modules it
  depends on and the standard library,
- the SHA-256 sums of both (`.sha256`).

The source and the SBOM carry an attestation: a statement, signed through
Sigstore with the identity of the workflow, of the commit and the workflow
run that produced them (SLSA provenance). A second attestation binds the
SBOM to the source archive. Verify a downloaded file with the GitHub CLI:

```sh
gh attestation verify go-reseal-v1.2.3.tar.gz --repo moznion/go-reseal
gh attestation verify go-reseal-v1.2.3.tar.gz --repo moznion/go-reseal \
  --predicate-type https://cyclonedx.org/bom
```

The `go` command does not use these files. It verifies a module it
downloads against the Go checksum database.

The modules of the repository are developed with `replace` directives, so
that the core and a module that uses it are tested together. A module with
such a directive cannot be required by another one, so the modules are
released together at one version, from a commit on `main` that
`.github/scripts/pin-modules.sh` prepared: it requires the modules of the
repository at that version and has no `replace` directive for them. The
root module is tagged first, since the other modules download it. The `Release`
workflow refuses a tag on any other kind of commit.

The `Supply chain` workflow rehearses this for every change without
publishing anything (`.github/scripts/release-rehearsal.sh`): it pins a copy
of the modules, puts each into a module proxy on disk as the archive the
public proxy would serve, and builds and vets each one, with its tests, from
that archive alone.

## Review status

The library has not been reviewed by independent cryptographers.
