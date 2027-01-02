# Check your copy of Marshal before you run it

Marshal sees what your agents do, so a fake copy would be a good disguise
for an attacker. Anyone may copy open-source code, change it and publish it
under a similar name.

[← Back to the README](../README.md)

## What nobody can promise

**There is no switch that turns off someone else's copy.** Whoever copies
the code can delete the switch. One that we could pull from afar would also
be a way into every company that uses Marshal, so there isn't one.

**A program can't vouch for itself.** `marshal-ai about` prints the version,
where it was installed from and a fingerprint of its code. A malicious copy
could print the right answers. So check from outside, before the first run.

## Before you install

1. Use this address only: `https://github.com/Aryan-Madaan/marshal`.
   Marshal is **not on PyPI yet**. A package called `marshal-ai` there today
   would not be ours.
2. Install one exact commit, not "whatever is newest". Pick one on GitHub
   whose tests passed, and use its full 40-character id:

   ```bash
   pip install "marshal-ai[config] @ git+https://github.com/Aryan-Madaan/marshal@<full commit id>"
   ```

   Git checks the content against that id, so the same id is always the
   same code.
3. Read what you install, or have someone do it. The core has no
   dependencies, so there is nothing else to read.

Releases will carry a signed record of which repository and commit built
them. Once there is one, `gh attestation verify <file> --repo
Aryan-Madaan/marshal` checks it without running Marshal.

## After you install

Run `marshal-ai about` on two machines with the same version: the
fingerprints must match. Each start through `load_project` also writes the
version, commit, fingerprint and rules version to the audit trail. That
shows an unexpected upgrade or an edited file. It doesn't catch a copy that
was built to lie.

## Limit what a bad copy could do

- **Never give Marshal a cloud key.** It doesn't need one: it reads files
  you export. Anything calling itself Marshal that asks for a cloud password
  or administrator access is not behaving like this project.
- Run it as a user that can only read the logs and write its own folder.
- Block its network access except to your alert address.
- Keep a copy of the audit trail's anchor somewhere Marshal can't write
  (see [audit](audit-and-compliance.md)).

If an attacker already holds your cloud keys, they don't need Marshal.
Short-lived sign-ins and least privilege are what protect you there.
