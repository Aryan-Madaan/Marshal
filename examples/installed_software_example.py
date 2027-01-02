"""Find retired versions in a container's parts list.

Syft, Trivy and most image scanners write such a list (an "SBOM"). This makes a
small one and checks it offline. Known security holes need the public list,
which `marshal-ai machine --update-db` downloads first. Run it with:

    python examples/installed_software_example.py
"""

import json
import tempfile
from pathlib import Path

from marshal_ai.machine import check
from marshal_ai.software import read_sbom

PARTS = {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "components": [
        {"type": "application", "name": "python", "version": "3.8.10", "purl": "pkg:generic/python@3.8.10"},
        {"type": "application", "name": "node", "version": "16.20.0", "purl": "pkg:generic/node@16.20.0"},
        {"type": "library", "name": "requests", "version": "2.33.0", "purl": "pkg:pypi/requests@2.33.0"},
    ],
}

with tempfile.TemporaryDirectory() as folder:
    parts_list = Path(folder) / "image.cdx.json"
    parts_list.write_text(json.dumps(PARTS))
    report = check(read_sbom(parts_list), db_dir=folder).report  # an empty folder: no downloaded list

for finding in report.findings:
    print(f"[{finding.severity.upper()}] {finding.title}\n  {finding.fix}")
print("\nNot checked:")
for note in report.not_checked:
    print(f"  {note}")
assert len(report.findings) >= 2
