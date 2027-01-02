# Check your copy of Marshal before you run it

Marshal sees what your agents do, so a fake copy would be a good disguise
for an attacker. Anyone may copy open-source code, change it and publish it
under a similar name.

[← All documentation](../README.md)

## What nobody can promise

**There is no switch that turns off someone else's copy.** Whoever copies
the code can delete the switch. One that we could pull from afar would also
be a way into every company that uses Marshal, so there isn't one.

**A program can't vouch for itself.** `marshal-ai about` prints the version,
where it was installed from and a fingerprint of its code. A malicious copy
could print the right answers. So check from outside, before the first run.

## Before you install

1. The package is `marshal-ai` on PyPI, and the source is
   `https://github.com/Aryan-Madaan/marshal`. Nothing else is ours. Check the
   spelling: lookalike names are a common trick.
2. Install one exact version, not "whatever is newest":

   ```bash
   pip install "marshal-ai[config]==<version>"
   ```

3. Check that our repository built it. Each release carries a signed record of
   the repository and commit it came from. This checks it without running
   Marshal:

   ```bash
   pip download --no-deps marshal-ai==<version>
   gh attestation verify marshal_ai-<version>-py3-none-any.whl --repo Aryan-Madaan/marshal
   ```

   It proves where the file came from, not that the code is free of mistakes.
4. Read what you install, or have someone do it. The core has no
   dependencies. `[config]` adds one, PyYAML.

Rather build from source? Pick a commit whose tests passed and use its full
40-character id, so the same id is always the same code:

```bash
pip install "marshal-ai[config] @ git+https://github.com/Aryan-Madaan/marshal@<full commit id>"
```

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
  (see [audit](../operations/audit-trail.md)).

If an attacker already holds your cloud keys, they don't need Marshal.
Short-lived sign-ins and least privilege are what protect you there.
