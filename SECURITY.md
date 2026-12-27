# Security

## Reporting a vulnerability

Report it privately through GitHub: open the **Security** tab of this repository and choose
**Report a vulnerability**. Please do not open a public issue for something that could be used against
people who have this installed.

Say which package and version, what you ran, what happened, and what you expected. A command or a page
that reproduces it is worth more than a description.

Fixes go into the newest release. Older versions are not patched.

## What this is, and what it is not

Agent Guards is a tripwire, not a boundary. It looks at a command, a package name, a page or a payment
before an agent acts on it, and warns or blocks when it recognises something. It does not contain the
agent. Something it does not recognise goes through, and an attacker who knows the rules can write
around them. Run agents with the least access they need, in a sandbox where you can, and treat this as
one more chance to catch a mistake.

[CORPUS.md](CORPUS.md) lists what it is tested against, including the cases it misses.

So:

- **A missed detection is usually not a vulnerability.** It is still useful. If it is not already in
  CORPUS.md, a public issue is fine.
- **These are vulnerabilities**, and belong in a private report:
  - getting code to run, or a file to be read or written, through any of the guards, the MCP servers or
    the plugin
  - getting a hosted endpoint to reach a private or internal address
  - getting a client to accept a rules bundle that was not signed by this project
  - an input that hangs or crashes a guard so that the action it should have checked goes ahead
  - a vulnerable dependency that can be reached from any of these
