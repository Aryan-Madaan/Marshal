# Roadmap

In order, without dates. The [product plan](https://aryan-madaan.github.io/Marshal/plan.html)
shows the same in pictures, and the [changelog](../../CHANGELOG.md) what is done.

[← All documentation](../README.md)

## Being built

**Sign in with your company account.** Approvers use the OpenID Connect sign-in
they already have, and their groups set what they may approve.

## Next: part of your infrastructure

A library inside the agent's own process can't stop code that is trying to get
out. The network can. So Marshal will help you set that up, prove it works and
watch that it keeps working.

1. **Ready-made deployments** for Docker Compose and Kubernetes. The agent can
   reach Marshal and nothing else. Only Marshal holds the real keys.
2. **A web gateway**, so an agent without internet access can still open the
   websites you approve, with every connection recorded.
3. **An escape test** that runs where the agent runs, tries the usual ways
   round, and fails your pipeline if one works.
4. **Bypass detection** from the network logs your cloud or cluster already
   keeps: an agent that talked to anything other than Marshal is reported.

Blocking stays with the tools made for it: your cluster's network policies,
cloud firewall or container runtime. Marshal writes their rules and checks them.

## Later

- **Collect from your clouds**: installed software and retired versions, read
  with the sign-in you already have.
- **Connect once, keep watching**: scheduled checks, and messages to your phone
  or chat.
- **Roles for stop and resume**, as approvals have today.
- **Chroma on Python 3.15**, once its `onnxruntime` dependency has builds there.
- **CrewAI as an extra**, once it allows current `mcp` and `openai` versions.
- **Version 1.0**, after an independent security audit.

## Not planned

- **An AI that approves risky actions.** A person or a fixed rule does that.
- **A new agent framework.** Marshal fits around the one you use.
- **A remote off switch for other people's copies.** It would be a way into
  every company that uses Marshal. See [verify your copy](../getting-started/verify-your-copy.md).
