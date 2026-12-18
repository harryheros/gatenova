# Contributing

Thank you for helping. Bug reports, ideas, and questions are welcome as
GitHub issues; security problems go through SECURITY.md, privately.

## Before your first pull request: the CLA

GateNova is published under the AGPL-3.0 and also licensed commercially
(COMMERCIAL.md). To include your code in both, contributions are accepted
under the **GateNova Contributor License Agreement** (CLA.md). In short:

- you keep the copyright in what you write;
- you allow the maintainer to license it under other terms as well,
  including commercial ones;
- the maintainer promises it also stays available under the AGPL.

When you open your first pull request, a bot asks you to sign by posting a
comment; it takes a minute and covers all your later contributions. A pull
request cannot be merged until the CLA is signed. If your employer has
rights in your work, it needs to agree first: ask for the corporate
agreement through https://novaod.com/licensing.

Issues, comments and reviews need no CLA.

## Making a change

- Open an issue first for anything larger than a fix, so the approach can
  be agreed before you spend time on it.
- Every change comes with tests: show that they fail without the change and
  pass with it.
- Before submitting: `gofmt -l .` prints nothing, `make check` and
  `go test -race ./...` pass, and for changes to the firewall, routing, or
  services, `sudo test/netns-e2e.sh build/novad` passes too.
- Changes to the disk image (image/) are checked by booting it:
  `test/qemu/run.py` explains how.
- The Go code keeps external dependencies minimal (`golang.org/x/crypto`
  and `golang.org/x/sys`), and the web interface uses few packages. A new
  dependency must have a permissive license (MIT, BSD, Apache-2.0, ISC)
  and be added, with its license text, to THIRD_PARTY_NOTICES.md. Code
  under GPL-family or other copyleft licenses cannot be accepted into
  GateNova itself.
- Do not paste code from elsewhere unless its license is permissive, and
  say where it came from in the pull request.
- Note user-visible changes in CHANGELOG.md under "Unreleased".

## For the maintainer: setting up CLA signing

Use the CLA Assistant GitHub App (https://cla-assistant.io): connect the
repository, point it at CLA.md, and require its status check on `main` in
the branch protection rules. Signatures are recorded with the GitHub
account and date. Until it is set up, ask each contributor to post this on
their pull request, and keep the link:

> I have read the GateNova Contributor License Agreement (CLA.md, version
> 1.0) and I agree to it for this and all my future contributions.

## For the maintainer: the release signing key

Routers install an update only if the release's `SHA256SUMS` is signed by
the key in `image/gatenova-release.gpg` (it becomes
`/etc/systemd/import-pubring.gpg` in the image). The release workflow
signs with the private half, kept in the `GN_SIGNING_KEY` secret. To create
the key once, on your own computer:

```sh
gpg --batch --passphrase '' --quick-gen-key "GateNova releases" ed25519 sign never
gpg --list-keys "GateNova releases"        # note the fingerprint
gpg --export <fingerprint> > image/gatenova-release.gpg
gpg --armor --export-secret-keys <fingerprint>
```

Commit `image/gatenova-release.gpg`. Paste the output of the last command
into the repository's **Settings › Secrets and variables › Actions** as a
new secret named `GN_SIGNING_KEY`, and keep a copy of it offline: without
it, no router can be updated again (each would need a fresh install). To
change keys later, ship an image that trusts both, old and new
(`gpg --export <old> <new>`), before signing with the new one.
