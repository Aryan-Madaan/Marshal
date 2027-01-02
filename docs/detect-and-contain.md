# Detect and contain

[← Back to the README](../README.md)

Stopping one call doesn't stop a hijacked agent from trying the next one.
`defend` reads your audit trails, finds attacks that take several events to
see, and, if you ask it to, stops the agent until a person releases it.

```bash
marshal-ai defend audit.db                                  # what is going on? changes nothing

# from cron, every few minutes, across every place your agents run
marshal-ai defend aws-prod=aws.db azure=azure.db onprem=onprem.db \
    --quarantine quarantine.db --contain high --never agent:billing-agent --alerts alerts.db
```

It exits 1 when it found something high or critical and 2 when it couldn't
run or a trail was unreadable or altered, so cron or your monitoring can act
on that. The command line records alerts but doesn't page anyone. To send
them, use a notifier:

```python
from marshal_ai import AlertManager, Quarantine, WebhookNotifier, contain, defense_alerts, detect

quarantine = Quarantine("quarantine.db", audit_sink=sink)
detections = detect({"aws-prod": aws_sink, "onprem": onprem_sink})
actions = contain(detections, quarantine, threshold="high", dry_run=False, never={"agent:billing-agent"})
AlertManager("alerts.db", notifiers=[WebhookNotifier(url, secret=key)]).process(
    defense_alerts(detections, actions, quarantine, "quarantine.db"), source="defend")
```

For the quarantine to reach your agents, wrap their policy in
`QuarantineToolPolicy` with the same `quarantine.db`, or start the decision
service with `--quarantine`.

## What it finds

| Severity | An agent or tool server that… | False alarm if |
|---|---|---|
| high | kept trying to send data or secrets where it is not allowed | A new, legitimate destination is missing from the allowlist and the agent tried it in several ways. |
| high | tried many different tools it is not allowed to use | Its permissions were just tightened, or it was given a task that needs tools it was never granted. |
| critical | read untrusted content, then tried to get data out | It read an ordinary outside page, and its own task then needed destinations you have not allowed. |
| high | changed or copied a tool definition and is still being called | The server's owner shipped a new version of the tool, or two servers honestly share a tool name. |
| low | used a tool it has never used before | A release added the tool, or this is a rare task such as a month-end job. |
| medium | keeps asking for approval of something that was declined | Different, legitimate requests to the same tool were each declined, or nobody answered and they timed out. |
| high | was read by several agents that then tried the same refused thing | Many agents read this source anyway, and a policy change now refuses something they all normally do. |
| low | was active in two environments at the same time | It is deployed in both environments on purpose, or two unrelated agents share a name. |

## Watch your cloud, code host and servers too

Export the logs and name them in the same command. Marshal needs no cloud
password and no network for this.

```bash
marshal-ai defend agents=audit.db aws=cloudtrail/ github=github-audit.json onprem=/var/log/auth.log
```

It reads AWS CloudTrail, the Azure Activity Log, Microsoft Entra sign-in
logs, Google Cloud Audit Logs, the GitHub organisation audit log and Linux
sshd logs, plain or gzipped, one file or a whole folder. It looks for:

- audit logging or a sign-in protection switched off;
- a password guessed after many tries, and access handed out afterwards;
- the root account being used;
- administrator rights or a long-lived key given out;
- storage, code, or an admin or database port opened to the internet;
- a stolen key being tried on many services;
- many secrets read, or many databases and stores deleted, within minutes.

Marshal can't stop a cloud account, so each finding gives the first step to
take by hand. Everything in the files is judged, however old, and the report
prints the period they cover. Anything it couldn't read is listed and the
command exits 2.

Oracle Cloud Audit and Alibaba Cloud ActionTrail exports are read too. Not
every rule works on every cloud: on Oracle it can't see guessed passwords,
secret reads or use of the root account.

**The clouds' own alerts** go into the same report: AWS Security Hub and
GuardDuty, Microsoft Defender for Cloud, Google Security Command Center,
Oracle Cloud Guard, Alibaba Security Center, and any tool that writes OCSF
findings. They keep the vendor's words and severity. Marshal doesn't check
them and never stops an agent because of one.

```bash
aws securityhub get-findings --output json | marshal-ai defend hub=-
```

**Changes made outside Terraform.** If Terraform runs as its own account,
name it with `--terraform-account ID`. Security changes made by any other
account are then reported.

Check that your export is complete: `az monitor activity-log list` returns
50 records unless you pass `--max-events`, and `gcloud logging read` covers
one day unless you pass `--freshness`.

Know the gaps. It sees only what you exported, when you run it. It can't
tell whether a log is complete or was altered: an intruder who controls a
server can edit its `auth.log`. Azure doesn't log refused requests, and
reads of secrets appear only if data access logging is on. The formats were
built from the vendors' documentation and haven't been tried on every real
export, so please report a log it doesn't recognise.

Run `python examples/watch_cloud_logs_example.py`.

## One agent, many conversations

Use ids of the form `agent/conversation`, such as `support/chat-17`. Marshal
judges all of an agent's conversations together, so spreading an attack over
many of them hides nothing. It stops the agent when the evidence spans
conversations, and only the conversation when it doesn't.

The cost: someone who opens several conversations and provokes refusals in
each can get the whole agent stopped, if you turned stopping on. Put an agent
you can't do without under `--never`. Pseudonymized ids can't be grouped, and
the report says so.

Every report lists what it read and what it did not check. "Nothing
suspicious found" covers only what was read.

## What keeps it from causing an outage

Whoever can make an agent look hostile could get it stopped. So:

- it is a dry run unless you pass `--contain`;
- agents under `--never` are only reported;
- it stops at most three agents an hour by default, and says so when it
  holds back;
- it stops only the agent that acted, never the user or agent it acted for;
- the same refusal hitting three or more agents looks like a rule change,
  so it is reported and not acted on;
- it never releases anything. A person does, with
  `marshal-ai quarantine release`.

## Limits

It runs when you schedule it, so an attack has until the next run. It sees
only what goes through Marshal's guards and the logs you give it. Agent ids are trusted as written.
Clocks differ between machines, so events in different trails less than a
minute apart aren't treated as ordered.
