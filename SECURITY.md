# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report them privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability**. Include the GateNova version, how
to reproduce the problem and what you believe the impact is.

You can expect an acknowledgment within a few days. Once a fix is ready, a
release is published and the issue is described in the changelog, crediting
you if you wish.

## Supported versions

Fixes go into the latest release, which routers install through their
update page. Holders of a commercial license can arrange longer support
(COMMERCIAL.md). Security problems in Debian packages of the image are
fixed by releasing a new image with Debian's updated packages.

## Scope

Of particular interest:

- ways to reach the router, or devices behind it, from the internet when
  the configuration should not allow it;
- ways around network isolation (guest and IoT networks);
- sign-in, session, or two-step verification bypasses in the web interface;
- SSH authentication, key handling, PTY, or command-restriction bypasses;
- requests from the web interface that make the agent run something it
  should not, or read or write files it should not;
- crashes or hangs caused by network input or by the web interface;
- update or image handling that could install something not built by the
  release workflow.
