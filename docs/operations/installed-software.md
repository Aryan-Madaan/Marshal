# Check what is installed

[← All documentation](../README.md)

```bash
marshal-ai machine --update-db          # download the public list of known holes, then check this computer
marshal-ai machine --project .          # a project's lock files instead
marshal-ai machine --sbom image.cdx.json   # a container image, listed by Syft or Trivy
```

It finds software with known security holes, and Linux, Python and Node
versions that no longer get fixes. Problems are grouped by what you need to
upgrade, worst first.

Your list of packages is never sent anywhere. The download only shows which
kinds of software you asked about, such as "Debian" or "PyPI". Ubuntu's list
is large: allow about 1 GB of download, 1 GB of disk and several minutes.

`--fail-on high` exits 1 on a serious finding and 2 if the check could not be
completed.

## Limits

- It covers Debian, Ubuntu, Alpine, Red Hat, Rocky and AlmaLinux packages,
  and Python and npm packages. Other systems and languages are listed as not
  checked. On a Mac or Windows PC only Python and npm packages are checked.
- For Python and Node themselves it checks support dates, not known holes.
- Red Hat's list has only holes that are already fixed.
- It doesn't know whether the unsafe part is used, or whether you restarted
  a program after updating it.
- It looks only at the computer it runs on. It doesn't log in to your cloud.

A clean report is not proof of safety.

Runnable: [`examples/installed_software_example.py`](../../examples/installed_software_example.py).
