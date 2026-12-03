"""Build fabric-sentinel-use-cases.html from use_cases.json.

Python 3, standard library only. The output is a single self-contained HTML
file (inline CSS/JS, no CDN) that works offline when opened from disk.
"""
import html
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(HERE, "use_cases.json")
OUT_PATH = os.path.join(HERE, "..", "fabric-sentinel-use-cases.html")

LEVELS = ["Low", "Medium", "High"]
TRIAL_CLASS = {"Yes": "t-yes", "Partial": "t-partial", "No": "t-no"}
TRIAL_LABEL = {"Yes": "Trial: yes", "Partial": "Trial: partial", "No": "Trial: no"}


def esc(s):
    return html.escape(str(s), quote=True)


def inline(s):
    """Escape, then render `code` and **bold** (the only markup used in the JSON)."""
    out = esc(s)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)
    return out


def plain(s):
    return re.sub(r"[`*]", "", str(s))


def levels_in(value):
    """'Low–Medium' -> 'Low Medium' (space-separated, for data attributes)."""
    return " ".join(l for l in LEVELS if l in value)


def level_class(value):
    top = [l for l in LEVELS if l in value]
    return "lv-" + (top[-1].lower() if top else "medium")


def render_card(c, theme_name):
    rec = c["recommended"]
    search_blob = " ".join([
        c["id"], c["title"], c["status"], theme_name, c["what"],
        " ".join(c["how"]), " ".join(c["watch_out"]),
        " ".join(s["title"] for s in c["sources"]),
    ])
    how = "".join(f"<li>{inline(x)}</li>" for x in c["how"])
    watch = "".join(f"<li>{inline(x)}</li>" for x in c["watch_out"])
    sources = "".join(
        f'<li><a href="{esc(s["url"])}" target="_blank" rel="noopener">{esc(s["title"])}</a></li>'
        for s in c["sources"]
    )
    rec_chip = '<span class="chip rec" title="Recommended">★ Recommended</span>' if rec else ""
    return f'''
    <div class="card{' is-rec' if rec else ''}" id="{esc(c['id'])}" data-theme="{esc(c['theme'])}" data-trial="{esc(c['trial'])}"
         data-effort="{esc(levels_in(c['effort']))}" data-value="{esc(levels_in(c['value']))}"
         data-rec="{'1' if rec else '0'}" data-text="{esc(plain(search_blob).lower())}">
      <div class="card-head" onclick="toggleCard(this)">
        <div class="card-head-left">
          <span class="cid">{esc(c['id'])}</span>
          <span class="ctitle">{esc(c['title'])}</span>
        </div>
        <div class="card-head-right">
          {rec_chip}
          <span class="chip {TRIAL_CLASS[c['trial']]}">{esc(TRIAL_LABEL[c['trial']])}</span>
          <span class="chip ghost">Effort: {esc(c['effort'])}</span>
          <span class="chip {level_class(c['value'])}">Value: {esc(c['value'])}</span>
          <span class="chevron">▾</span>
        </div>
      </div>
      <div class="card-body">
        <div class="meta-grid">
          <div class="wide"><span class="k">Status</span><span class="v">{esc(c['status'])}</span></div>
          <div><span class="k">Works on a Fabric trial capacity</span><span class="v">{esc(c['trial'])}</span></div>
          <div><span class="k">Effort</span><span class="v">{esc(c['effort'])}</span></div>
          <div><span class="k">Value</span><span class="v">{esc(c['value'])}</span></div>
          <div><span class="k">Confidence</span><span class="v">{esc(c['confidence'])}</span></div>
          <div><span class="k">Theme</span><span class="v">{esc(c['theme'])} · {esc(theme_name)}</span></div>
        </div>
        <h4>What it is</h4>
        <p class="desc">{inline(c['what'])}</p>
        <h4>How</h4>
        <ul class="how">{how}</ul>
        <div class="watch"><h4>Watch out</h4><ul>{watch}</ul></div>
        <h4>Sources</h4>
        <ul class="sources">{sources}</ul>
      </div>
    </div>'''


def render_theme_section(theme, cases):
    mine = [c for c in cases if c["theme"] == theme["letter"]]
    cards = "\n".join(render_card(c, theme["name"]) for c in mine)
    n_rec = sum(1 for c in mine if c["recommended"])
    return f'''
    <section class="theme-section" id="theme-{esc(theme['letter'])}">
      <div class="theme-header">
        <span class="theme-letter">{esc(theme['letter'])}</span>
        <h2>{esc(theme['name'])}</h2>
        <span class="count-pill">{len(mine)} cases</span>
        {f'<span class="count-pill rec-pill">{n_rec} recommended</span>' if n_rec else ''}
      </div>
      <p class="theme-intro">{inline(theme['intro'])}</p>
      {cards}
    </section>'''


def render_toc(themes, cases):
    rows = []
    for t in themes:
        mine = [c for c in cases if c["theme"] == t["letter"]]
        rows.append(
            f'<a class="toc-item" href="#theme-{esc(t["letter"])}"><span class="toc-code">{esc(t["letter"])}</span>'
            f'<span class="toc-name">{esc(t["name"])}</span>'
            f'<span class="toc-n">{len(mine)}</span></a>'
        )
    return "\n".join(rows)


def render_legend(meta):
    rows = []
    for k, v in meta["trial_legend"].items():
        rows.append(f'<div class="legend-row"><span class="chip {TRIAL_CLASS[k]}">{esc(TRIAL_LABEL[k])}</span><span>{esc(v)}</span></div>')
    for k, v in meta["scale_legend"].items():
        rows.append(f'<div class="legend-row"><span class="chip ghost">{esc(k)}</span><span>{esc(v)}</span></div>')
    rows.append('<div class="legend-row"><span class="chip rec">★ Recommended</span><span>My pick for a first demo or pilot.</span></div>')
    return "\n".join(rows)


def render_list_block(title, items, css):
    lis = "".join(f"<li>{inline(x)}</li>" for x in items)
    return f'<div class="note {css}"><h3>{esc(title)}</h3><ul>{lis}</ul></div>'


def build_html(data):
    meta, themes, cases = data["meta"], data["themes"], data["cases"]
    total = len(cases)
    n_rec = sum(1 for c in cases if c["recommended"])
    n_trial = {k: sum(1 for c in cases if c["trial"] == k) for k in ("Yes", "Partial", "No")}
    sections = "\n".join(render_theme_section(t, cases) for t in themes)
    theme_opts = "".join(f'<option value="{esc(t["letter"])}">{esc(t["letter"])} — {esc(t["name"])}</option>' for t in themes)
    level_opts = "".join(f"<option>{l}</option>" for l in LEVELS)
    extras = "\n".join([
        render_list_block("Gotchas", data["gotchas"], "n-gotcha"),
        render_list_block("Retired or being retired", data["retired"], "n-retired"),
        render_list_block("Not verified", data["unverified"], "n-unverified"),
        render_list_block("Discarded", data["discarded"], "n-discarded"),
    ])
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(meta['title'])}</title>
<style>
:root {{
  --bg: #0b1220; --bg2: #111a2e; --card: #16213e; --card2: #1b2748;
  --txt: #e6ecf5; --muted: #93a3bd; --line: #26324f;
  --accent: #4da3ff; --accent2: #7c5cff;
  --red: #ff4d6d; --orange: #ff8a3d; --yellow: #ffd23f; --green: #59d99a; --gold: #f5c542;
}}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:linear-gradient(180deg,#0b1220,#0d1526); color:var(--txt);
  font-family:'Segoe UI',system-ui,-apple-system,Roboto,Arial,sans-serif; line-height:1.5; }}
a {{ color:var(--accent); text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
code {{ font-family:ui-monospace,Consolas,monospace; font-size:12.3px; background:var(--bg2);
  border:1px solid var(--line); border-radius:5px; padding:0 5px; color:#cfe3ff; word-break:break-word; }}
.wrap {{ max-width:1180px; margin:0 auto; padding:24px; }}
header.top {{ background:linear-gradient(120deg,#132244,#1a1440); border:1px solid var(--line);
  border-radius:16px; padding:28px 30px; margin-bottom:22px; }}
header.top h1 {{ margin:0 0 6px; font-size:26px; }}
header.top .sub {{ color:var(--muted); font-size:15px; }}
.badges {{ display:flex; gap:10px; flex-wrap:wrap; margin-top:16px; }}
.badge {{ background:var(--card); border:1px solid var(--line); border-radius:20px;
  padding:6px 14px; font-size:13px; color:var(--txt); }}
.badge b {{ color:var(--accent); }}
.snapshot {{ margin-top:14px; font-size:13px; color:var(--muted); border-left:3px solid var(--yellow); padding-left:10px; }}
.grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:18px; margin-bottom:22px; }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px 20px; }}
.panel h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
.toc-item {{ display:flex; align-items:center; gap:10px; padding:7px 10px; border-radius:9px;
  border:1px solid transparent; color:var(--txt); }}
.toc-item:hover {{ background:var(--card2); border-color:var(--line); text-decoration:none; }}
.toc-code {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; background:var(--bg2);
  border:1px solid var(--line); border-radius:6px; padding:2px 7px; color:var(--accent); min-width:28px; text-align:center; }}
.toc-name {{ flex:1; font-size:14px; }}
.toc-n {{ color:var(--muted); font-size:13px; }}
.legend-row {{ display:flex; align-items:flex-start; gap:10px; margin-bottom:9px; font-size:13px; color:var(--muted); }}
.legend-row .chip {{ flex:0 0 auto; }}
.controls {{ position:sticky; top:0; z-index:20; background:rgba(11,18,32,.94);
  backdrop-filter:blur(8px); border:1px solid var(--line); border-radius:12px;
  padding:12px 14px; margin-bottom:22px; display:flex; gap:10px; flex-wrap:wrap; align-items:center; }}
.controls input[type=search] {{ flex:1; min-width:220px; background:var(--bg2); border:1px solid var(--line);
  color:var(--txt); border-radius:9px; padding:9px 12px; font-size:14px; }}
.controls select {{ background:var(--bg2); border:1px solid var(--line); color:var(--txt);
  border-radius:9px; padding:9px 10px; font-size:14px; }}
.controls label {{ display:flex; align-items:center; gap:6px; font-size:13.5px; color:var(--txt);
  background:var(--bg2); border:1px solid var(--line); border-radius:9px; padding:8px 10px; cursor:pointer; }}
.controls button {{ background:var(--card2); border:1px solid var(--line); color:var(--txt);
  border-radius:9px; padding:8px 11px; font-size:13px; cursor:pointer; }}
.controls button:hover {{ border-color:var(--accent); }}
.controls .res {{ color:var(--muted); font-size:13px; margin-left:auto; white-space:nowrap; }}
.controls .res b {{ color:var(--accent); }}
.theme-section {{ margin-bottom:30px; }}
.theme-header {{ display:flex; align-items:center; gap:12px; margin:26px 0 6px; flex-wrap:wrap;
  padding-bottom:8px; border-bottom:2px solid var(--line); }}
.theme-header h2 {{ margin:0; font-size:20px; }}
.theme-letter {{ font-weight:800; font-size:16px; background:linear-gradient(135deg,var(--accent),var(--accent2));
  color:#04101f; border-radius:9px; width:32px; height:32px; display:flex; align-items:center; justify-content:center; }}
.count-pill {{ background:var(--accent); color:#04101f; font-weight:600; font-size:12px;
  border-radius:20px; padding:3px 11px; }}
.rec-pill {{ background:var(--gold); }}
.theme-intro {{ color:#c7d2e6; font-size:14px; margin:10px 0 16px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:13px;
  margin-bottom:12px; overflow:hidden; }}
.card.is-rec {{ border-left:4px solid var(--gold); }}
.card-head {{ display:flex; justify-content:space-between; align-items:center;
  padding:13px 17px; cursor:pointer; gap:12px; }}
.card-head:hover {{ background:var(--card2); }}
.card-head-left {{ display:flex; align-items:center; gap:12px; flex:1; min-width:0; }}
.cid {{ font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:var(--accent);
  background:var(--bg2); border:1px solid var(--line); border-radius:6px; padding:3px 9px; white-space:nowrap; }}
.ctitle {{ font-size:15px; font-weight:600; }}
.card-head-right {{ display:flex; align-items:center; gap:7px; flex-wrap:wrap; justify-content:flex-end; }}
.chip {{ font-size:11.5px; font-weight:700; border-radius:20px; padding:3px 10px; white-space:nowrap; }}
.t-yes {{ background:rgba(89,217,154,.14); color:var(--green); border:1px solid var(--green); }}
.t-partial {{ background:rgba(255,210,63,.14); color:var(--yellow); border:1px solid var(--yellow); }}
.t-no {{ background:rgba(255,77,109,.16); color:var(--red); border:1px solid var(--red); }}
.lv-high {{ background:rgba(77,163,255,.16); color:var(--accent); border:1px solid var(--accent); }}
.lv-medium {{ background:rgba(124,92,255,.15); color:#b3a1ff; border:1px solid var(--accent2); }}
.lv-low {{ background:rgba(147,163,189,.12); color:var(--muted); border:1px solid var(--muted); }}
.ghost {{ background:transparent; color:var(--muted); border:1px solid var(--line); }}
.rec {{ background:rgba(245,197,66,.15); color:var(--gold); border:1px solid var(--gold); }}
.chevron {{ color:var(--muted); transition:transform .18s; }}
.card.open .chevron {{ transform:rotate(180deg); }}
.card-body {{ display:none; padding:4px 17px 18px; border-top:1px solid var(--line); }}
.card.open .card-body {{ display:block; }}
.card-body h4 {{ margin:14px 0 4px; font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:var(--accent); }}
.meta-grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:10px 18px; margin:14px 0 4px; }}
.meta-grid .wide {{ grid-column:1 / -1; }}
.meta-grid .k {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.03em; }}
.meta-grid .v {{ font-size:13.5px; }}
.desc {{ color:#c7d2e6; font-size:14px; margin:4px 0 8px; }}
ul.how, .watch ul, ul.sources {{ margin:4px 0 8px; padding-left:20px; font-size:13.7px; color:#c7d2e6; }}
ul.how li, .watch li, ul.sources li {{ margin-bottom:4px; }}
.watch {{ background:var(--card2); border-left:4px solid var(--orange); border-radius:10px; padding:4px 14px 6px; margin:12px 0; }}
.watch h4 {{ color:var(--orange) !important; }}
.notes-section {{ margin-top:34px; }}
.note {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--accent2);
  border-radius:11px; padding:14px 18px; margin-bottom:12px; }}
.note h3 {{ margin:0 0 6px; font-size:15px; color:var(--accent); }}
.note ul {{ margin:0; padding-left:20px; font-size:13.7px; color:#c7d2e6; }}
.note li {{ margin-bottom:5px; }}
.n-gotcha {{ border-left-color:var(--orange); }}
.n-retired {{ border-left-color:var(--red); }}
.n-unverified {{ border-left-color:var(--yellow); }}
.n-discarded {{ border-left-color:var(--muted); }}
.empty {{ display:none; text-align:center; color:var(--muted); padding:30px; border:1px dashed var(--line); border-radius:12px; }}
footer {{ color:var(--muted); font-size:12.5px; text-align:center; margin:30px 0 10px; }}
.hidden {{ display:none !important; }}
@media (max-width:820px) {{
  .grid2 {{ grid-template-columns:1fr; }}
  .meta-grid {{ grid-template-columns:1fr 1fr; }}
  .card-head {{ flex-direction:column; align-items:flex-start; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <h1>{esc(meta['title'])}</h1>
    <div class="sub">A catalogue of things you can build when you put Microsoft Fabric and Microsoft Sentinel together:
      closing the loop, more telemetry, dashboards, ML, graphs, AI agents, protecting Fabric itself, and governance.</div>
    <div class="badges">
      <span class="badge"><b>{total}</b> use cases</span>
      <span class="badge"><b>{len(themes)}</b> themes</span>
      <span class="badge"><b>{n_rec}</b> recommended</span>
      <span class="badge">Fabric trial: <b>{n_trial['Yes']}</b> yes · <b>{n_trial['Partial']}</b> partial · <b>{n_trial['No']}</b> no</span>
    </div>
    <div class="snapshot">{esc(meta['snapshot'])}</div>
  </header>

  <div class="grid2">
    <div class="panel">
      <h2>Themes</h2>
      {render_toc(themes, cases)}
    </div>
    <div class="panel">
      <h2>How to read the cards</h2>
      {render_legend(meta)}
    </div>
  </div>

  <div class="controls">
    <input type="search" id="search" placeholder="Search ID, title, table, operation, product…" oninput="applyFilters()">
    <select id="fTheme" onchange="applyFilters()"><option value="">All themes</option>{theme_opts}</select>
    <select id="fTrial" onchange="applyFilters()">
      <option value="">Any trial support</option><option value="Yes">Works on trial</option>
      <option value="Partial">Partially on trial</option><option value="No">Needs paid capacity</option>
    </select>
    <select id="fEffort" onchange="applyFilters()"><option value="">Any effort</option>{level_opts}</select>
    <select id="fValue" onchange="applyFilters()"><option value="">Any value</option>{level_opts}</select>
    <label><input type="checkbox" id="fRec" onchange="applyFilters()"> ★ Recommended only</label>
    <button type="button" onclick="setAll(true)">Expand all</button>
    <button type="button" onclick="setAll(false)">Collapse all</button>
    <button type="button" onclick="resetFilters()">Reset</button>
    <span class="res" id="resCount"></span>
  </div>

  {sections}
  <div class="empty" id="emptyMsg">No use case matches these filters.</div>

  <div class="notes-section">
    <div class="theme-header"><h2>Watch out, retired, not verified and discarded</h2></div>
    {extras}
  </div>

  <footer>
    {total} use cases · research snapshot from public sources, November 2026 · not an official Microsoft artifact.
    Generated by generator/build_catalogue.py from generator/use_cases.json.
  </footer>
</div>

<script>
function toggleCard(head) {{ head.parentElement.classList.toggle('open'); }}
function setAll(open) {{
  document.querySelectorAll('.card:not(.hidden)').forEach(function(c) {{ c.classList.toggle('open', open); }});
}}
function resetFilters() {{
  ['search','fTheme','fTrial','fEffort','fValue'].forEach(function(id) {{ document.getElementById(id).value = ''; }});
  document.getElementById('fRec').checked = false;
  applyFilters();
}}
function applyFilters() {{
  var q = document.getElementById('search').value.trim().toLowerCase();
  var theme = document.getElementById('fTheme').value;
  var trial = document.getElementById('fTrial').value;
  var effort = document.getElementById('fEffort').value;
  var value = document.getElementById('fValue').value;
  var rec = document.getElementById('fRec').checked;
  var cards = document.querySelectorAll('.card');
  var visible = 0, visRec = 0;
  cards.forEach(function(c) {{
    var ok = true;
    if (theme && c.dataset.theme !== theme) ok = false;
    if (trial && c.dataset.trial !== trial) ok = false;
    if (effort && c.dataset.effort.split(' ').indexOf(effort) === -1) ok = false;
    if (value && c.dataset.value.split(' ').indexOf(value) === -1) ok = false;
    if (rec && c.dataset.rec !== '1') ok = false;
    if (q && c.dataset.text.indexOf(q) === -1) ok = false;
    c.classList.toggle('hidden', !ok);
    if (ok) {{ visible++; if (c.dataset.rec === '1') visRec++; }}
  }});
  document.querySelectorAll('.theme-section').forEach(function(s) {{
    var n = s.querySelectorAll('.card:not(.hidden)').length;
    s.classList.toggle('hidden', n === 0);
  }});
  document.getElementById('emptyMsg').style.display = visible === 0 ? 'block' : 'none';
  document.getElementById('resCount').innerHTML = '<b>' + visible + '</b> / ' + cards.length +
    ' cases · ' + visRec + ' recommended';
}}
document.addEventListener('DOMContentLoaded', function() {{
  applyFilters();
  if (location.hash) {{
    var el = document.getElementById(location.hash.slice(1));
    if (el && el.classList.contains('card')) el.classList.add('open');
  }}
}});
</script>
</body>
</html>'''


def main():
    with open(DATA_PATH, encoding="utf-8") as f:
        data = json.load(f)
    out = build_html(data)
    with open(OUT_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)
    cases = data["cases"]
    by_theme = {}
    for c in cases:
        by_theme[c["theme"]] = by_theme.get(c["theme"], 0) + 1
    print("OK -> " + os.path.normpath(OUT_PATH))
    print("Total cases:", len(cases), "| recommended:", sum(c["recommended"] for c in cases))
    print("By theme:", by_theme)


if __name__ == "__main__":
    main()
