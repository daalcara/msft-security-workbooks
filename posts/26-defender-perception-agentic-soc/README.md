# Microsoft Perception: an agentic SOC inside Defender

> **TL;DR** — **Perception** is the new agentic layer in the Defender portal. Instead of one chat assistant, you get a team of specialized agents (triage, investigation, threat hunting, detection authoring, identity and exposure risk reduction, remediation). They work in **sessions** that you can follow like a Kanban board, and they run **playbooks** (predefined, multi-agent workflows). The important part: when an agent wants to *change* something, the session stops at **Waiting for input** and a human decides.

## 1. Start from "what would you like to do next?"

**Perception → New Chat** isn't an empty prompt. It opens with **What's happening** in your tenant:

- *21 sessions started in the last 7 days are awaiting input*
- *New attack paths may have emerged in your Azure environment* (run **Identify attack paths** again)
- *Stay on top of posture remediation* (run **Plan for posture remediation**)
- *New alert: a potentially malicious URL click was detected* (run **Triage alert**)

![Perception chat](images/26-perception-chat.png)

That's the shift: the SOC queue isn't only alerts anymore, it's also *agents waiting for you*.

## 2. The agents

**Perception → Agents** lists the agents in use and the ones ready to set up. In my lab:

| Agent | Status | What it does (short version) |
|---|---|---|
| AI Risk Remediation Agent (Preview) | Active | Investigates AI agent risks and proposes fixes |
| Attack Investigation Agent | Active | Reconstructs the full attack story of an incident |
| Detection Authoring Agent | Active | Finds detection gaps and writes rules |
| Identity Risk Reduction Agent (Preview) | Active | Finds identity protection gaps |
| Incident Remediation Agent (Preview) | Ready for setup | Checks each claim and asset in an incident and recommends evidence-backed remediation |
| Threat Hunting Agent (Preview) | Ready for setup | Hunts for activity related to a Threat Analytics article |

![Perception agents](images/26-agents.png)

Each agent shows **Your access** (*Run access* in my case), so you can control who can start which agent.

## 3. Sessions: the agents' Kanban

**Perception → Sessions** shows the work by status: **In progress**, **Waiting for input**, **Completed** and **Ended with failures**. You can filter by method, by who started it and by agent. My lab examples: *Protect against a threat – Actor profile*, *Detect emerging threats – Vulnerability profile*, *Investigate attack – Incident...*, *Reduce exposures risk – Apply vulnerability shielding* (that's the one from [post 22](../22-exposure-management-vulnerability-shielding/)).

![Sessions](images/26-sessions.png)

The **Waiting for input** column (red border) is the one to watch. That's where an agent has a plan and needs approval or more information.

## 4. Playbooks: multi-agent workflows

**Perception → Playbooks**: predefined instructions that orchestrate one or more agents. 13 ready to run in my lab, each with its **required input**:

| Playbook | Input |
|---|---|
| Triage alert | Alert |
| Protect against a threat | Threat intelligence article |
| Detect emerging threats | Threat intelligence article |
| Investigate attack | Incident or alert |
| Extract threat intelligence | Threat intelligence article |
| Identify attack paths | Azure subscription |

Two more need setup first: **Hunt for a threat** and **Remediate AI Driven Attack**. Playbooks can also be triggered by **automation rules**, so "every high-severity phishing alert → Triage alert playbook" is one rule away (see [post 19](../19-defender-cases-and-ai-automation/)).

![Perception playbooks](images/26-playbooks.png)

## How I'd roll it out

1. **Read-only first.** Start with *Triage alert* and *Investigate attack*: they produce reports, they don't change anything.
2. **One owner for "Waiting for input".** If nobody owns that column, sessions will pile up (21 in a week in my lab).
3. **Then remediation, with a small scope.** Exposure and identity risk reduction propose changes, so review them like any change request.
4. **Watch cost & usage.** There's an *Insights → Cost & Usage* page. Agents consume capacity, so keep an eye on it.

## Links

- [Security Copilot agents overview](https://learn.microsoft.com/copilot/security/agents-overview)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; user names, avatars and some session titles are blurred.*
