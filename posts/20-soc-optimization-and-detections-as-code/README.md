# SOC optimization + detections as code (Content hub & Repositories)

> **TL;DR** — Two features that together answer "are my detections any good, and how do I ship new ones safely?". **SOC optimization** tells you where coverage or data is wasted (70 active recommendations in my lab). **Content hub** is now one catalogue for Sentinel analytics rules *and* Defender custom detections. **Repositories** pushes your rules from GitHub with CI/CD, so detections become code with reviews and history.

## 1. SOC optimization: the to-do list nobody writes for you

**Microsoft Sentinel → SOC optimization** in the Defender portal. In my demo tenant: **70 active** and **154 completed** recommendations.

![SOC optimization](images/20-soc-optimization.png)

There are three kinds of recommendations I actually use:

- **Threat-based coverage**: pick a threat scenario and see how many of the recommended detections you have. Mine: *AiTM* 36/59, *SAP* 43/60, *Human Operated Ransomware* 25/73. That last one is the one I'd fix first.
- **Data value**: tables you pay for that no rule or hunt query uses. Either use them or move them to the data lake tier.
- **Cost**: the page now opens with a **"Lower Defender data costs"** banner (don't pay twice for XDR data you already get).

> How I use it: once a month, export the list and turn the top 5 into tickets. Mark the rest as *not relevant* so the list stays honest.

## 2. Content hub: one catalogue for SIEM and XDR content

**Content hub** now lives in the Defender portal and mixes Sentinel solutions with Defender XDR content. In my lab: **534 solutions**, **447 standalone** items, 71 installed and 57 updates. Installed solutions show an **XDR Update** badge when there's new XDR-ready content for them, and there's a **SIEM Migration** button right at the top.

![Content hub](images/20-contenthub.png)

Two habits that save time:

1. Filter by **Updates** before you go hunting for new content. 57 pending updates means 57 detections you think you have but run an old version of.
2. When a recommendation from SOC optimization says "add rule X", install it from here, not by copy-pasting KQL from a blog.

## 3. Repositories: detections as code

**Microsoft Sentinel → Repositories** connects a GitHub (or Azure DevOps) repo to your workspace. Every commit to the branch you choose triggers a deployment of the ARM/JSON content in it: analytics rules, automation rules, hunting queries, parsers, playbooks and workbooks.

My lab has one GitHub connection, status **Succeeded**:

![Repositories](images/20-repositories.png)

The flow I recommend:

```
feature branch ──PR──► review (KQL + entity mapping) ──merge──► main ──Sentinel Repositories──► workspace
```

- Keep one folder per content type (`analytics/`, `hunting/`, `workbooks/`...). The deployment script picks them up by type.
- Use the ARM templates in this repo as a starting point: [post 17](../17-protect-fabric-with-sentinel/) has 6 analytics rules in one `sentinel-rules.arm.json`, and [post 15](../15-workbooks-as-code/) shows how I build and test workbooks as code.
- Don't edit a rule in the portal after it's managed by the repo. The next commit will overwrite it (which is the point).

## Try it yourself

1. Open **SOC optimization** and pick one *threat-based coverage* scenario. Install the missing rules from Content hub.
2. Fork this repo, connect it under **Repositories** to a **test** workspace, point it at `posts/17-protect-fabric-with-sentinel/`.
3. Change a rule's severity in a PR, merge, and watch the deployment status go to *Succeeded*.

## Links

- [SOC optimization](https://learn.microsoft.com/azure/sentinel/soc-optimization/soc-optimization-access)
- [Deploy content from a repository](https://learn.microsoft.com/azure/sentinel/ci-cd)
- [Content hub](https://learn.microsoft.com/azure/sentinel/sentinel-solutions-deploy)

*Screenshots from my demo tenant; names, accounts and URLs are blurred.*
