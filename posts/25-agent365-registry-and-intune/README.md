# Agent 365 in practice: registry, agent map, shadow AI, tools (and Intune agents)

> **TL;DR** — **Agent 365** is the control plane for AI agents in the Microsoft 365 admin center: one **registry** for every agent (Microsoft, Copilot Studio, Foundry *and* third-party platforms like Anthropic, Amazon Bedrock or Google Vertex), an **agent map**, a **Shadow AI** tab for agents running on managed devices that nobody registered, and a **Tools** inventory (plugins, skills, MCP servers, connectors). On the endpoint side, Intune now has its own **Security Copilot agents**, starting with a **Vulnerability Remediation Agent**.

In [post 8](../08-ai-agents-security-agent365/) I built a workbook on top of Agent 365 data. This post shows the product itself, as it looks after Ignite 2026.

## 1. Overview

**M365 admin center → Agents → Overview**. My demo tenant:

| Card | Value |
|---|---|
| Agent registry | **15,671** agents |
| Active users | 4 (it's a lab...) |
| Agent run-time | 3.85 hours worked by agents |
| Connected platforms | 4 |
| Tools | **1,547** plugins, MCP servers and other tools |
| Pending requests for agents | 25 |
| Agents at risk | **545** |

![Agent 365 overview](images/25-a365-overview.png)

## 2. All agents: Registry, Requests, Shadow AI

**All agents** has three tabs. The **Registry** shows the totals that matter for governance: *at risk*, *without owners*, *unmanaged* and *local agents*. You can filter by platform and risk level, and there's an *AI mode* search ("show me agents without owners that use MCP servers").

![All agents](images/25-a365-all.png)

The **Shadow AI** tab is my favourite: agents running on **managed devices** that are *not* registered in Agent 365. In my lab: Antigravity, ChatGPT, Claude, Codex, Devin, Goose Desktop... 20 entries.

![Shadow AI](images/25-a365-shadowai.png)

> Same idea as the *Local agents* tab in Defender ([post 21](../21-ai-agent-inventory-local-agents/)), seen from the IT/governance side. Use one for "who should own this?" and the other for "is this risky?".

## 3. Agent map

The **Agent map** clusters agents by platform (or tag): Agent Builder (7,472), Copilot Studio (6,040), Foundry (1,227), third party (662), Microsoft (36), SharePoint (14), and connected clouds like **Anthropic**, **Amazon Bedrock** and **Google Vertex**. It also shows agents at risk, without owners and unmanaged. Click a bubble to drill in.

![Agent map](images/25-a365-map.png)

## 4. Tools: plugins, skills, MCP servers, connectors

This is the part security teams usually miss. An agent is only as dangerous as the tools it can call. In my lab: **776 plugins**, **11 skills**, **745 MCP servers** and **15 connectors**.

![Tools](images/25-a365-tools.png)

745 MCP servers is a lot of doors. My review order:

1. MCP servers published by *unknown* or external publishers.
2. Tools with write actions (send mail, create files, call external APIs).
3. Tools used by agents *without owners*.

## 5. Intune: Security Copilot agents for endpoints

In the **Intune admin center → Agents** there's a **Security Copilot agents** page. The first one is the **Vulnerability Remediation Agent (Preview)**. In its own words, it *"uses Microsoft Defender data to track security issues and help you fix the most important ones first using AI-driven risk assessments"*. And the banner says it: *Security Copilot is now included in your Microsoft 365 E5 plan*.

![Intune Security Copilot agents](images/25-intune-agents.png)

It pairs well with the Intune home dashboard, where the backlog is obvious (100 devices not compliant, 13 policies with errors or conflicts in my lab):

![Intune home](images/25-intune-home.png)

…and with **vulnerability shielding** in Defender ([post 22](../22-exposure-management-vulnerability-shielding/)): shield now, let the Intune agent drive the actual patch.

## Try it yourself

1. **M365 admin center → Agents → All agents → Shadow AI**: export the list and send it to the owners of those devices.
2. **Agent map**: filter *Agents without owners* and assign a sponsor (or retire the agent).
3. **Tools**: sort MCP servers by publisher and review the external ones.
4. **Intune → Agents**: set up the Vulnerability Remediation Agent on a pilot group.

## Links

- [Microsoft Agent 365](https://learn.microsoft.com/microsoft-agent-365/)
- [Vulnerability Remediation Agent in Intune](https://learn.microsoft.com/intune/agents/vulnerability-remediation-agent)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; user names, device names and IDs are blurred.*
