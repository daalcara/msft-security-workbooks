# Every AI agent in one list, including the ones on your devs' laptops

> **TL;DR** — The Defender portal now has an **AI Agents** inventory, "Powered by A365". In my demo tenant it shows **15,679 cloud agents** (Copilot Studio, Foundry, third-party...) with risk, exposure and blast radius. There's also a second tab I didn't expect: **Local agents**, the coding agents running inside VS Code on managed devices (GitHub Copilot, Claude Code, Codex, Roo Code...). That's shadow AI you can finally *see*.

## Why this matters

Back in [post 10](../10-shadow-ai-detection/) I built a workbook to *guess* at shadow AI from network and process logs. And [post 8](../08-ai-agents-security-agent365/) covered Agent 365 from the governance side. This new view is the SOC side: which agents exist, how risky they are, and how much damage one could do if it's compromised.

## 1. Cloud agents

**AI Agents** page (`security.microsoft.com/ai-inventory`) → **Cloud agents** tab. The top cards:

- **Total agents**: 15,679 (from the Agent 365 registry).
- **Monitored cloud agents**: 15.7K over the last 7 days.
- **Agents at high risk level**: 0 right now (good).
- **Critical agents**: 13,648. These are the ones that touch critical assets, so they go to the top of your list.

![Cloud agents inventory](images/21-ai-inventory.png)

Each agent has a **platform**, its **Entra agent ID**, **status** (draft/published), **dynamic agent risk**, **exposure level**, **blast radius level** and the number of **recommendations**. Sort by *blast radius = High* and *exposure = High* and you have your review list.

The risk indicators I saw in the agent details are exactly what you'd want to hunt for:

| Indicator | What it means in practice |
|---|---|
| Dormant | Nobody has used it in weeks, but it still has permissions |
| Orphaned | The owner left or the account was deleted |
| Compromised owner | The owner's identity is flagged as risky |
| Data exfiltration exposure | It can read sensitive data *and* send it somewhere |
| Outdated model | It runs on a model version that should be retired |

## 2. Local agents (the cool part)

The **Local agents** tab shows the AI coding agents that Defender for Endpoint finds on managed devices. My lab has **8**: several *VSCode GitHub Copilot* versions, *Roo Code*, *Claude Code*, *Codex*... with version, device, account and risk.

![Local agents](images/21-local-agents.png)

Why I like this:

- **Version tracking**: you can see who runs an old extension (0.48.1 next to 0.78.x in my screenshot).
- **Unsanctioned tools**: if your policy is "GitHub Copilot only", the other rows are your conversation starters, not a blocking list.
- **Exposure**: local agents run with the developer's permissions, on a box that often has cloud credentials. A *Medium* exposure there deserves a look.

## Hunting for the same thing in Advanced hunting

If you want to cross-check the inventory or build an alert, this query finds AI coding extensions on devices from file events:

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has @"\.vscode\extensions\"
| extend Extension = extract(@"\\extensions\\([^\\]+)\\", 1, FolderPath)
| where Extension has_any ("github.copilot", "anthropic.claude-code", "openai.chatgpt", "rooveterinaryinc.roo-cline", "saoudrizwan.claude-dev", "continue.continue")
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Devices = dcount(DeviceId) by Extension
| order by Devices desc
```

> Extension IDs change over time; check the VS Code Marketplace and adjust the list.

## Try it yourself

1. Defender portal → **AI Agents** (`/ai-inventory`).
2. Cloud agents: add the filter *Dynamic agent risk = High or Medium* and sort by *Blast radius level*.
3. Local agents: export the list and compare it with your approved-tools list.

## Links

- [Microsoft Agent 365](https://learn.microsoft.com/microsoft-agent-365/)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; device names, accounts and agent IDs are blurred.*
