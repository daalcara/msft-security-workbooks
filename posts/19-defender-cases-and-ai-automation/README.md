# Cases, SLAs and AI-generated playbooks in the Defender portal

> **TL;DR** — Ignite 2026 turned the Defender portal into a proper case-management tool. There are now **Cases** (not just incidents) with custom fields, custom statuses and **SLA timers**. **Enhanced automation rules** run at tenant level across workspaces, and you can write a playbook by just *describing* it: the **Playbook Generator** builds it for you. I tried all of it in my demo tenant; this post is the tour.

## Why I care

For years the honest answer to "where do you track SOC work?" was "incidents in Sentinel, plus ServiceNow, plus a spreadsheet". Two things were missing in the portal: real case management (owners, SLAs, fields that match *your* process) and automation that doesn't need a Logic Apps expert. Both landed at Ignite.

## 1. Cases

**Cases** sits in the left nav. You get a queue with the columns you'd expect from a ticketing tool: status, priority, owner, the agent that worked on it and **SLA** columns. In my tenant the **Alert Triage Agent** had already triaged items (5/5 in the summary bar), and there were 148 items in the queue.

![Cases queue](images/19-cases.png)

You can add, remove and reorder columns, so each team can build the view it needs:

![Cases columns](images/19-cases-columns.png)

## 2. Custom fields, statuses and SLAs

Under **Case management settings** you define:

- **Custom fields**: in my lab, things like *BMC Helix Case*, *Owning Team* or *TLP*. Great for keeping the external ticket ID, or for routing.
- **Custom statuses**: your workflow, not a fixed New/Active/Closed list.
- **SLA management**: policies with one or more timers (for example "Time To React" for High/Medium), which show up as SLA columns in the queue.

![Custom fields](images/19-custom-fields.png)

![SLA policies](images/19-sla.png)

> Tip: start with one SLA policy per severity and only *Time to react*. Add *Time to resolve* when you trust the data.

## 3. Enhanced automation rules

**Automation → Automation rules** now includes *enhanced* rules. The big differences from classic Sentinel automation rules:

- They're **tenant-level** and can cover **multiple workspaces**.
- New triggers: **When case is created/updated** and **When alert is created**.
- New actions: **Run generated playbook**, **Send case email**, **Update case** (assign, set fields, change status...).

My demo tenant has 17 of them:

![Enhanced automation rules](images/19-automation-rules.png)

## 4. Playbooks you describe instead of build

When you open **Playbooks** you get this intro: native, AI-powered automation inside the portal.

![Playbooks intro](images/19-playbooks-intro.png)

**Create → Playbook Generator**: you describe what you want ("when a Defender alert has a malicious IP, block it on the firewall and add a comment to the case"), it proposes the steps, you review them and save. The generated playbooks live next to your classic Logic Apps playbooks (236 in total in my lab). Input types are **Defender Alert**, **Defender Incident/Case** and **Sentinel Incident**.

![Playbooks list](images/19-playbooks.png)

Things I learned the hard way:

- There's a limit of **100 AI-generated playbooks** per tenant (my lab hit it; you'll see the banner). Clean up your tests.
- A generated playbook does nothing until an automation rule calls it (the *Active automation* column shows it).
- Review the generated steps like you'd review a junior's PR. Especially anything that isolates devices or disables users.

## 5. Workbooks are here too

Sentinel workbooks now live in the Defender portal as well (**My workbooks**, **Templates**, **Examples**), so you don't need to jump to Azure for dashboards anymore. Every workbook in this repo opens from here.

![Workbooks in the Defender portal](images/19-workbooks.png)

## Try it yourself

1. Defender portal → **Cases** → settings (gear) → create 2–3 custom fields and an SLA policy.
2. **Automation → Automation rules** → new enhanced rule, trigger *When case is created*, condition *severity = High*, action *Update case* (owner + custom field).
3. **Playbooks → Create → Playbook Generator** → describe a simple enrichment (e.g. "add the device's risk score as a comment") → test it on a sample alert → hook it to the rule.

## Links

- [What's new in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/whats-new)
- [Automation in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/automation/automation)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; names, accounts and IDs are blurred.*
