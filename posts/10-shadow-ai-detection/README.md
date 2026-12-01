# Who's talking to ChatGPT at 3 AM? Hunting shadow AI with Sentinel (three flavors)

> **TL;DR** — Three Sentinel workbooks and 70 hunting queries to answer "which AI tools are people (and scripts) actually using?". One flavor looks at endpoints through Defender for Endpoint, one looks at AI apps against your Defender for Cloud Apps sanctioning, and one looks at Microsoft 365 Copilot, Purview DLP/labels and email. Use whichever matches the licenses you have, or all three.

## Why I built this

Every security conversation I have lately ends up at the same place: *"we know people use AI, we just don't know how much, which tools, or with what data."* Blocking chatgpt.com in the proxy and calling it a day doesn't really work anymore. There are desktop apps, CLIs (`claude`, `codex`), VS Code extensions, local models with Ollama, and of course Microsoft 365 Copilot itself, which is sanctioned but still needs watching.

The good news: if you already have Defender XDR data in Sentinel, most of the signal is already in your workspace (network, process and image-load events, plus CloudAppEvents for Copilot). It just needed some queries and a place to look at them.

What convinced me to package it: the first time I ran it, the top hit wasn't a developer playing with Cursor. It was a **scheduled script running as SYSTEM** calling an AI API every day. Nobody knew it existed.

## What you get

### Flavor 1: endpoints (Defender for Endpoint)

`mde-ai-usage.workbook.json`, 21 visualizations, using only `Device*` tables:

- KPI tiles: devices with AI traffic, shadow AI installed, active AI tools, and **SYSTEM scripts → AI**.
- The critical section: SYSTEM / service accounts connecting to AI APIs.
- Network trend per AI service, top devices/users, and an hour-of-day chart (off-hours peaks = worth a look).
- AI software inventory, Ollama model operations (`pull`, `serve`, `run`), AI CLIs and **child processes launched by AI tools** (agentic tools running shell commands, anyone?).
- AI extensions in VS Code, a per-user risk profile, CUDA / ONNX / PyTorch DLLs (local model inference) and a breakdown by device group.

![MDE summary and SYSTEM scripts](images/10-mde-summary.png)

![AI software inventory](images/10-mde-software.png)

### Flavor 2: AI apps vs. your MDCA sanctioning

`mdca-ai-apps.workbook.json`, 16 visualizations focused on a specific list of apps (ChatGPT/OpenAI, Claude, GitHub Copilot, Cursor, OpenRouter, Ollama, Cline). Each one gets an **MDCA status** (Sanctioned / Blocked / Unclassified), plus a section for "blocked in Defender for Cloud Apps but still generating traffic" and per-user/per-device views.

![AI apps with MDCA status](images/10-mdca-apps.png)

### Flavor 3: Copilot, Purview and data leaving

`purview-ai-governance.workbook.json`, 20 visualizations:

- Microsoft 365 Copilot Chat interactions, **human users vs. autonomous agents**, plugin/agent changes and interactions per country.
- Purview auto-labeling: top policies, labels per workload, documents labeled "Copilot Restricted".
- DLP: **policies still in Audit mode**, top users with violations, trend per workload and bulk downloads (>30 files/hour).
- Email: documents sent to personal mailboxes and attachment volume to external domains.
- Azure AI Studio access and Purview configuration changes.

![Copilot humans vs agents](images/10-purview-copilot.png)

### The query packs

The `queries/` folder holds 70 standalone hunting queries (33 endpoint, 15 CloudAppEvents, 22 Purview/email), each with a title, a suggested severity and a one-line "why it matters". They go a bit further than the workbooks: AI browser extensions, AI software in the vulnerability management inventory, AI libraries installed with pip, emails received from AI vendors, and so on. Paste them into Advanced Hunting or Sentinel Logs and go.

## How it works

Nothing fancy: `has_any` against a list of AI domains, process names and app names. The query that found the SYSTEM script looks like this:

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(30d)
| where InitiatingProcessAccountName in~ ("system", "network service", "local service") or InitiatingProcessAccountName == ""
| where RemoteUrl has_any ("openai.com", "anthropic.com", "cohere.com", "claude.ai", "perplexity.ai", "mistral.ai", "groq.com", "deepseek.com", "huggingface.co")
| project TimeGenerated, DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

The MDCA flavor maps domains to an app and then to a status:

```kql
| extend MDCAStatus = case(
    AIApp == "ChatGPT / OpenAI",  "✅ Sanctioned",
    AIApp == "Anthropic Claude",   "✅ Sanctioned",
    AIApp == "Ollama",             "🚫 Blocked",
    AIApp == "Cline",              "🚫 Blocked",
    "- Unclassified")
```

And the Copilot flavor splits humans from agents by the Security Copilot agent account name prefix:

```kql
CloudAppEvents
| where Application == "Microsoft 365 Copilot Chat" and ActionType == "CopilotInteraction"
| extend UserType = iff(AccountDisplayName startswith "SecurityCopilotAgentUser", "Autonomous agent", "Human user")
| summarize Interactions = count() by bin(TimeGenerated, 1d), UserType
```

## Deploy it

1. In the Defender portal (security.microsoft.com), go to **Microsoft Sentinel → Threat management → Workbooks → Add workbook → Edit → Advanced editor**, paste the JSON of the flavor you want and **Apply**, then save. Open it from the Sentinel workspace: there's no workspace picker, the workbook uses the one it's saved in.
2. What each flavor needs in the workspace:

| Flavor | Tables | Connector / license |
|---|---|---|
| Endpoints | `DeviceNetworkEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents`, `DeviceInfo` | Microsoft Defender XDR connector streaming MDE device tables (MDE P2) |
| MDCA apps | `DeviceNetworkEvents`, `DeviceProcessEvents` | Same as above; Defender for Cloud Apps for the actual sanctioning |
| Copilot / Purview | `CloudAppEvents`, `MicrosoftPurviewInformationProtection`, `OfficeActivity`, `EmailAttachmentInfo` | Defender XDR (Cloud Apps + Office 365 tables), Microsoft Purview Information Protection and Microsoft 365 (Office) connectors |

3. For the query packs, a few endpoint queries use `DeviceTvmBrowserExtensions` and `DeviceTvmSoftwareInventory` (Defender Vulnerability Management). Those tables aren't streamed to Sentinel, so run them in Defender Advanced Hunting.

## Gotchas / limits

- **The time picker caps at 30 days.** Every query also has a hardcoded `ago(30d)`, so choosing 90 days still shows 30. Change the `ago()` if you need more history.
- **The MDCA status is hardcoded.** The `case()` reflects one environment's decisions. Edit it to match your own Cloud Apps catalog (same for the "Blocked apps" section, which filters on Ollama and Cline).
- **No MB numbers in the MDCA flavor.** Volumes need Cloud Discovery (`McasShadowItReporting`); you get connection counts instead.
- **Domain lists age fast.** Add the new AI services you care about.
- **Agent detection relies on a display name prefix** (`SecurityCopilotAgentUser`). If your agents use other identities, adjust it.
- **The internal domain is a placeholder.** The email queries use `let internalDomain = "contoso.com";`, so change it or the personal-email query returns nothing useful.
- These are hunting views, not analytics rules. SYSTEM → AI is a good candidate for a scheduled rule (with an allowlist).
- Hits on `api.openai.com` don't mean data leaked. They mean someone, or something, is talking to it. Go ask before you escalate. 🙂

## Files

| File | What it is |
|---|---|
| `mde-ai-usage.workbook.json` | Endpoint flavor (Defender for Endpoint tables) |
| `mdca-ai-apps.workbook.json` | AI apps vs. Defender for Cloud Apps status |
| `purview-ai-governance.workbook.json` | Copilot, Purview labels/DLP and email |
| `queries/mde-ai-hunting.kql` | 33 endpoint hunting queries |
| `queries/cloudappevents-ai-hunting.kql` | 15 CloudAppEvents hunting queries |
| `queries/purview-ai-hunting.kql` | 22 Purview / Office / email hunting queries |
| `images/` | Screenshots |

Back to the [index](../../README.md).
