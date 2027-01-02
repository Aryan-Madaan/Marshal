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
only what goes through Marshal's guards. Agent ids are trusted as written.
Clocks differ between machines, so events in different trails less than a
minute apart aren't treated as ordered.
