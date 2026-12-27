# Entra Agent ID: agents get identities, Conditional Access and risk

> **TL;DR** — AI agents are now first-class identities in Microsoft Entra. **Agent ID** gives each agent its own identity (from a *blueprint*), **Conditional Access** can target agents, and **ID Protection** calculates **agent risk** the same way it does for users. In my demo tenant: 15,678 agents, 51,212 agent identities, CA policies created by the **Conditional Access Optimization Agent**, and 2 high-risk agents (one already confirmed compromised).

## Why it matters

Until now an agent was "a service principal somebody created" or worse, "a user account somebody shared". No owner, no lifecycle, no risk signal. With Agent ID the identity team gets the same tools for agents that it has for people: inventory, policies, risk and sign-in logs.

## 1. The agent estate

**Entra admin center → Entra ID → Agents → Overview**:

- **15,678 agents** in the organization (powered by Agent 365, see [post 25](../25-agent365-registry-and-intune/)).
- **51,212 agent identities**: an agent can use more than one identity. 34 created in the last 30 days, 51,210 enabled for access.
- **Agent blueprints**: the parent templates that agent identities are created from (441 in my lab, most created in this tenant and some added from another one).
- **Agent lifecycle policies (Preview)** and agent **sign-in logs**.

![Agents overview](images/24-entra-agents.png)

The **Agent identities** list shows each identity with its creation date, status and **lifecycle compliance**, and you can create or disable identities from here:

![Agent identities](images/24-agent-identities.png)

> First thing to check: 51,212 identities vs 51,210 *active*. How many of those does anyone actually use? Lifecycle policies are there to retire the rest.

## 2. Conditional Access for agents

CA policies now have an assignment called **"Users, agents or workload identities"**, so agents are a target like anything else. There's also a new **Policy plans (Preview)** feature to group several policies into one plan. And the **Conditional Access Optimization Agent** (Security Copilot) proposes policies for you: in my lab it created **26** of the 88 policies (2 Microsoft-managed, 60 created by admins).

![Conditional Access policies](images/24-ca-policies.png)

Example policy: *"Agent access control, supplier triage"*. It's on, it includes **1 resource** and it **blocks access**. Think of it as "this agent has no business calling that API":

![Agent CA policy](images/24-ca-agent-policy.png)

Patterns I'd start with:

| Policy | Why |
|---|---|
| Block agents from resources they don't need | Least privilege at sign-in time, not only at consent time |
| Block high-risk agents | Same idea as the user risk policy, for agents |
| Report-only first | Agents don't complain when they break; workflows do. Use *Policy impact* before turning it on |

## 3. Risky agents in ID Protection

**ID Protection → Risky agents**. My lab: **High 2, Medium 20, Low 531**, with the usual actions: *Confirmed compromised*, *Confirmed safe*, *Dismiss risk*. A *Finance Data Analysis Agent* is already marked **confirmed compromised**. That's exactly the kind of agent you want to block with CA before anything else.

![Risky agents](images/24-risky-agents.png)

There's also a banner: the risky agents report now covers **local agents** too, through Agent 365.

## KQL: who changed my Conditional Access policies?

When an agent (or a person) proposes policies, you want an audit trail:

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where Category == "Policy" and OperationName has "conditional access policy"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend Policy = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Policy, Result
| order by TimeGenerated desc
```

## Try it yourself

1. **Entra ID → Agents → Overview**: compare *agent identities* vs *active*, and look at the blueprints.
2. **ID Protection → Risky agents**: triage the High ones (confirm compromised or safe).
3. Create one CA policy in **report-only** that blocks *high-risk agents*, and check *Policy impact* after a week.

## Links

- [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/)
- [Conditional Access overview](https://learn.microsoft.com/entra/identity/conditional-access/overview)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; user names, agent IDs and avatars are blurred.*
