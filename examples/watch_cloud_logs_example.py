"""Find an intruder in log files exported from a cloud account and a server.

Marshal needs no cloud credentials and no network: export the logs, point it at the files. The two tiny logs
written here are made up. The same check from a shell, or cron:

    python -m marshal_ai.cli defend aws=cloudtrail-folder/ onprem=/var/log/auth.log

Run: python examples/watch_cloud_logs_example.py
"""

import json
import tempfile
from pathlib import Path

from marshal_ai.defend import detect, render_defense_report
from marshal_ai.logs import read_logs


def aws(event_id, minute, source, name, **extra):
    return {
        "eventID": event_id, "eventTime": f"2027-01-02T10:{minute:02d}:00Z", "eventSource": source, "eventName": name,
        "sourceIPAddress": "203.0.113.9",
        "userIdentity": {"type": "IAMUser", "accountId": "111122223333", "userName": "sam",
                         "arn": "arn:aws:iam::111122223333:user/sam"},
        **extra,
    }


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        trail = Path(folder, "cloudtrail.json")
        trail.write_text(json.dumps({"Records": [
            *(aws(f"f{i}", i, "signin.amazonaws.com", "ConsoleLogin", responseElements={"ConsoleLogin": "Failure"})
              for i in range(5)),
            aws("in", 6, "signin.amazonaws.com", "ConsoleLogin", responseElements={"ConsoleLogin": "Success"}),
            aws("key", 8, "iam.amazonaws.com", "CreateAccessKey", requestParameters={"userName": "backup"}),
            aws("off", 9, "cloudtrail.amazonaws.com", "StopLogging", requestParameters={"name": "main"}),
        ]}))
        auth = Path(folder, "auth.log")
        auth.write_text("".join(
            f"2027-01-02T11:00:0{i}+00:00 web1 sshd[{100 + i}]: Failed password for deploy "
            "from 198.51.100.7 port 40000 ssh2\n" for i in range(6)
        ) + "2027-01-02T11:00:30+00:00 web1 sshd[200]: Accepted password for deploy "
            "from 198.51.100.7 port 40001 ssh2\n")

        reads = {"aws": read_logs(trail), "onprem": read_logs(auth)}
        # Check this first: anything Marshal could not read is not covered, whatever the findings say.
        for label, read in reads.items():
            print(f"{label}: {read.records} records, problems: {read.problems or 'none'}")
        print()
        print(render_defense_report(detect({label: read.events for label, read in reads.items()})))


if __name__ == "__main__":
    main()
