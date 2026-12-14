"""Render the diagrams, benchmark table and equation images in docs/assets.

Needs matplotlib, playwright (with chromium) and the Inter font. Not part of the package.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from playwright.sync_api import sync_playwright

OUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "assets"


def render_latex_figures() -> None:
    plt.rcParams["mathtext.fontset"] = "cm"

    # equations for docs/architecture.md
    fig = plt.figure(figsize=(10.4, 4.45), dpi=260)
    fig.patch.set_facecolor("#ffffff")
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)

    rows = [
        (
            "Operation map",
            r"$o : \mathrm{Subject} \times \mathrm{Handle}^{?} \to \mathrm{HTTPResponse}, \qquad (R_V,\; R_{A\to V},\; R_\varnothing,\; R_{A\to A})$",
            0.88,
        ),
        (
            "Witness set (BOLA)",
            r"$\mathcal{W}_V = \{\,(p, v) \in \mathrm{InfLeaves}(R_V) \;\mid\; v,\; \mathrm{skel}(v) \notin \mathrm{Values}(R_\varnothing \cup R_{A\to A})\,\}$",
            0.70,
        ),
        (
            "Self-scoped ratio",
            r"$\rho_{\mathrm{self}} = \frac{|\{(p,v)\in \mathrm{InfLeaves}(R_{A\to V}) \mid \mathrm{InfLeaves}(R_{A\to A})[p] = v\}|}{\max(|\mathrm{InfLeaves}(R_{A\to A})|,\, 1)} \geq 0.70$",
            0.50,
        ),
        (
            "Vertical congruence",
            r"$\kappa_V = \frac{|\mathrm{TypePaths}(R_V) \cap \mathrm{TypePaths}(R_A)|}{\max(|\mathrm{TypePaths}(R_V)|,\, 1)} \geq 0.65 \quad (\mathrm{with}\; R_\varnothing\;\mathrm{denied})$",
            0.30,
        ),
        (
            "Write isolation",
            r"$\Delta_V(c) \Leftrightarrow c \in \mathrm{Values}(S_V^{\mathrm{post}}) \setminus \mathrm{Values}(S_V^{\mathrm{pre}}), \qquad \Delta_A(c) \Leftrightarrow c \in \mathrm{Values}(S_A^{\mathrm{post}}) \setminus \mathrm{Values}(S_A^{\mathrm{pre}})$",
            0.11,
        ),
    ]

    for label, tex, y in rows:
        ax.text(
            0.025,
            y,
            label,
            fontsize=9.5,
            fontfamily="Inter",
            fontweight="medium",
            color="#6b7280",
            va="center",
            ha="left",
        )
        ax.text(
            0.21,
            y,
            tex,
            fontsize=11.0,
            color="#111827",
            va="center",
            ha="left",
        )
        if y > 0.15:
            ax.plot([0.025, 0.975], [y - 0.095, y - 0.095], color="#e5e7eb", lw=0.8)

    fig.savefig(OUT_DIR / "eq_formal_model.png", dpi=260, facecolor="#ffffff", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)

    # metric definitions for docs/evaluation.md
    fig2 = plt.figure(figsize=(10.2, 1.95), dpi=260)
    fig2.patch.set_facecolor("#ffffff")
    ax2 = fig2.add_axes([0.0, 0.0, 1.0, 1.0])
    ax2.axis("off")
    ax2.set_xlim(0, 1)
    ax2.set_ylim(0, 1)

    eval_rows = [
        (
            "Detection metrics",
            r"$\mathrm{Prec} = \frac{\mathrm{TP}}{\mathrm{TP}+\mathrm{FP}}\;(\mathrm{N/A}\;\mathrm{if}\;0/0), \qquad \mathrm{Rec} = \frac{\mathrm{TP}}{\mathrm{TP}+\mathrm{FN}+\mathrm{Abst}_{+}}, \qquad \mathrm{FPR} = \frac{\mathrm{FP}}{\mathrm{FP}+\mathrm{TN}+\mathrm{Abst}_{-}}$",
            0.69,
        ),
        (
            "Verdict partition",
            r"$\mathrm{TN} = |\{\mathrm{safe\_negated}\}| \qquad (\mathrm{strictly\ separated\ from}\quad \mathrm{Abst} = |\{\mathrm{blocked},\; \mathrm{unresolved}\}|)$",
            0.27,
        ),
    ]
    for label, tex, y in eval_rows:
        ax2.text(
            0.025,
            y,
            label,
            fontsize=9.5,
            fontfamily="Inter",
            fontweight="medium",
            color="#6b7280",
            va="center",
            ha="left",
        )
        ax2.text(0.21, y, tex, fontsize=10.8, color="#111827", va="center", ha="left")
    ax2.plot([0.025, 0.975], [0.48, 0.48], color="#e5e7eb", lw=0.8)
    fig2.savefig(OUT_DIR / "eq_eval_metrics.png", dpi=260, facecolor="#ffffff", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig2)


ARCHITECTURE_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1120px;
    height: 610px;
    background: #ffffff;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
    color: #18181b;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  svg { width: 1120px; height: 610px; display: block; }
  .frame { fill: #ffffff; stroke: #27272a; stroke-width: 1.25; rx: 8; ry: 8; }
  .zone { fill: #fafafa; stroke: #3f3f46; stroke-width: 1.1; rx: 7; ry: 7; }
  .card { fill: #ffffff; stroke: #52525b; stroke-width: 1.1; rx: 6; ry: 6; }
  .title { font-size: 14px; font-weight: 600; fill: #18181b; }
  .label { font-size: 13px; font-weight: 500; fill: #18181b; }
  .sub { font-size: 11px; font-weight: 400; fill: #52525b; }
  .mono { font-family: "JetBrains Mono", monospace; font-size: 11px; fill: #3f3f46; }
  .edge-txt { font-size: 11.5px; font-weight: 500; fill: #52525b; }
  .wire { fill: none; stroke: #27272a; stroke-width: 1.25; stroke-linejoin: round; }
  .wire-dash { fill: none; stroke: #52525b; stroke-width: 1.15; stroke-dasharray: 4 3; }
  .icon { fill: none; stroke: #27272a; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
</style>
</head>
<body>
<svg viewBox="0 0 1120 610" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#27272a"/>
    </marker>
    <marker id="arrow-muted" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#52525b"/>
    </marker>
  </defs>

  <rect x="115" y="26" width="248" height="58" class="card"/>
  <g transform="translate(133, 45)">
    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" class="icon"/>
    <polyline points="14 2 14 8 20 8" class="icon"/>
  </g>
  <text x="166" y="51" class="title">OpenAPI 3.x / HAR 1.2</text>
  <text x="166" y="69" class="sub">specs, traffic traces, trace bundles</text>

  <rect x="735" y="26" width="245" height="58" class="card"/>
  <g transform="translate(753, 45)">
    <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" class="icon"/>
    <circle cx="9" cy="7" r="4" class="icon"/>
    <path d="M23 21v-2a4 4 0 0 0-3-3.87" class="icon"/>
    <path d="M16 3.13a4 4 0 0 1 0 7.75" class="icon"/>
  </g>
  <text x="788" y="51" class="title">Subject contexts</text>
  <text x="788" y="69" class="sub">victim, attacker, anon, peer-self</text>

  <line x1="363" y1="55" x2="435" y2="55" class="wire-dash"/>
  <text x="444" y="59" class="edge-txt">OperationGraph (value-free)</text>

  <line x1="650" y1="55" x2="735" y2="55" class="wire-dash"/>
  <text x="656" y="42" class="sub">ScopePolicy</text>

  <rect x="34" y="114" width="1052" height="470" class="frame"/>
  <g transform="translate(52, 129)">
    <rect x="2" y="2" width="16" height="12" rx="2" class="icon"/>
    <line x1="2" y1="18" x2="18" y2="18" class="icon"/>
  </g>
  <text x="80" y="143" class="title">viper-authz</text>

  <rect x="76" y="164" width="968" height="258" class="zone"/>
  <g transform="translate(94, 179)">
    <polyline points="4 17 10 11 4 5" class="icon"/>
    <line x1="12" y1="19" x2="20" y2="19" class="icon"/>
  </g>
  <text x="124" y="194" class="title">Discovery, replay, and differential engine</text>

  <rect x="116" y="216" width="248" height="178" class="card"/>
  <text x="136" y="242" class="title">Graph and binding</text>

  <rect x="136" y="256" width="208" height="36" class="card"/>
  <text x="240" y="279" text-anchor="middle" class="label">operation_graph.py</text>

  <rect x="136" y="302" width="208" height="36" class="card"/>
  <text x="240" y="325" text-anchor="middle" class="label">graph_synthesis.py</text>

  <rect x="136" y="348" width="208" height="36" class="card"/>
  <text x="240" y="371" text-anchor="middle" class="label">operation_binding.py</text>

  <rect x="466" y="240" width="188" height="128" class="card"/>
  <g transform="translate(548, 258)">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" class="icon"/>
  </g>
  <text x="560" y="306" text-anchor="middle" class="title">ExactReplayExecutor</text>
  <text x="560" y="326" text-anchor="middle" class="sub">ProxyHandler({}) · no redirects</text>
  <text x="560" y="344" text-anchor="middle" class="sub">V · A→V · anon · A→A lanes</text>

  <rect x="756" y="216" width="248" height="178" class="card"/>
  <text x="776" y="242" class="title">CSNIOracle (oracle.py)</text>

  <rect x="776" y="256" width="208" height="58" class="card"/>
  <text x="880" y="280" text-anchor="middle" class="label">4-view read oracle</text>
  <text x="880" y="298" text-anchor="middle" class="sub">Leaf diff · skeletons · self-scope</text>

  <rect x="776" y="324" width="208" height="58" class="card"/>
  <text x="880" y="348" text-anchor="middle" class="label">4-phase write oracle</text>
  <text x="880" y="366" text-anchor="middle" class="sub">Pre → canary → post → restore</text>

  <rect x="76" y="446" width="968" height="114" class="zone"/>
  <g transform="translate(94, 461)">
    <rect x="3" y="11" width="14" height="10" rx="2" class="icon"/>
    <path d="M7 11V7a3 3 0 0 1 6 0v4" class="icon"/>
  </g>
  <text x="122" y="476" class="title">Verdict lattice and redaction</text>

  <rect x="116" y="492" width="276" height="50" class="card"/>
  <text x="254" y="513" text-anchor="middle" class="label">Confirmed findings (tier3 – tier5)</text>
  <text x="254" y="531" text-anchor="middle" class="mono">confirmed_bola · bola_write · bfla</text>

  <rect x="422" y="492" width="276" height="50" class="card"/>
  <text x="560" y="513" text-anchor="middle" class="label">Safe negated &amp; abstentions</text>
  <text x="560" y="531" text-anchor="middle" class="mono">enforced · self_scoped · public · blocked</text>

  <rect x="728" y="492" width="276" height="50" class="card"/>
  <text x="866" y="513" text-anchor="middle" class="label">Privacy boundary (privacy.py)</text>
  <text x="866" y="531" text-anchor="middle" class="mono">scrubbed headers + hmac-sha256 digests</text>

  <polyline points="115,55 56,55 56,284 113,284" class="wire" marker-end="url(#arrow)"/>
  <polyline points="857,84 857,104 560,104 560,237" class="wire" marker-end="url(#arrow)"/>

  <line x1="364" y1="286" x2="463" y2="286" class="wire" marker-end="url(#arrow)"/>
  <line x1="466" y1="324" x2="367" y2="324" class="wire" marker-end="url(#arrow)"/>

  <line x1="654" y1="286" x2="753" y2="286" class="wire" marker-end="url(#arrow)"/>
  <line x1="756" y1="324" x2="657" y2="324" class="wire" marker-end="url(#arrow)"/>

  <line x1="880" y1="394" x2="880" y2="443" class="wire" marker-end="url(#arrow)"/>
  <line x1="560" y1="368" x2="560" y2="443" class="wire-dash" marker-end="url(#arrow-muted)"/>
  <line x1="254" y1="394" x2="254" y2="443" class="wire-dash" marker-end="url(#arrow-muted)"/>
</svg>
</body>
</html>
"""


BENCHMARKS_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1020px;
    background: #ffffff;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
    color: #111827;
    padding: 28px 34px 24px 34px;
  }
  .header-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 14px;
  }
  .doc-title {
    font-size: 16px;
    font-weight: 600;
    color: #111827;
    letter-spacing: -0.01em;
  }
  .doc-meta {
    font-size: 12px;
    color: #6b7280;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
  }
  col.c-name { width: 28%; }
  col.c-val { width: 18%; }
  th {
    text-align: left;
    font-size: 13px;
    font-weight: 500;
    color: #374151;
    padding: 13px 16px;
    border-bottom: 1px solid #d1d5db;
    background: #ffffff;
  }
  th.csni {
    color: #111827;
    font-weight: 600;
    background: #ffffff;
  }
  td {
    padding: 13px 16px;
    border-bottom: 1px solid #e5e7eb;
    vertical-align: top;
    font-variant-numeric: tabular-nums;
  }
  tr:last-child td { border-bottom: 1px solid #d1d5db; }
  td.csni {
    background: #e8f1ff;
  }
  .b-title {
    font-size: 13.5px;
    font-weight: 500;
    color: #111827;
    margin-bottom: 2px;
  }
  .b-sub {
    font-size: 11.5px;
    font-style: italic;
    color: #6b7280;
  }
  .m-main {
    font-size: 13.5px;
    font-weight: 600;
    color: #111827;
    margin-bottom: 2px;
  }
  .m-main.muted {
    font-weight: 400;
    color: #374151;
  }
  .m-sub {
    font-size: 11.5px;
    font-style: italic;
    color: #4b5563;
  }
  .foot {
    margin-top: 10px;
    font-size: 11.5px;
    color: #6b7280;
  }
</style>
</head>
<body>
  <div class="header-row">
    <div class="doc-title">Oracle evaluation summary (loopback HTTP)</div>
    <div class="doc-meta">91 total evaluations · 427 HTTP requests · 0/0 metrics shown as N/A</div>
  </div>
  <table>
    <colgroup>
      <col class="c-name">
      <col class="c-val">
      <col class="c-val">
      <col class="c-val">
      <col class="c-val">
    </colgroup>
    <thead>
      <tr>
        <th>Benchmark</th>
        <th class="csni">viper-authz (CSNI)</th>
        <th>Naive-200</th>
        <th>Similarity-70%</th>
        <th>VIPER-v1</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>
          <div class="b-title">OWASP VAmPI</div>
          <div class="b-sub">16 checks (vuln=1 &amp; 0), 96 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">16 / 16 exact</div>
          <div class="m-sub">1.000 F1 · 0.000 FPR</div>
        </td>
        <td>
          <div class="m-main muted">5 / 16 exact</div>
          <div class="m-sub">0.267 F1 · 0.786 FPR</div>
        </td>
        <td>
          <div class="m-main muted">11 / 16 exact</div>
          <div class="m-sub">0.444 F1 · 0.357 FPR</div>
        </td>
        <td>
          <div class="m-main muted">3 / 16 exact</div>
          <div class="m-sub">0.000 Rec · 13 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">DVGA GraphQL</div>
          <div class="b-sub">12 checks (easy &amp; hard), 52 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">12 / 12 exact</div>
          <div class="m-sub">1.000 F1 · 2 Abst</div>
        </td>
        <td>
          <div class="m-main muted">2 / 12 exact</div>
          <div class="m-sub">0.286 F1 · 1.000 FPR</div>
        </td>
        <td>
          <div class="m-main muted">7 / 12 exact</div>
          <div class="m-sub">0.667 F1 · 0.200 FPR</div>
        </td>
        <td>
          <div class="m-main muted">1 / 12 exact</div>
          <div class="m-sub">0.000 Rec · 8 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">Damn Vulnerable RESTaurant</div>
          <div class="b-sub">14 checks (REST BOLA/BFLA), 68 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">14 / 14 exact</div>
          <div class="m-sub">1.000 F1 · 2 Abst</div>
        </td>
        <td>
          <div class="m-main muted">7 / 14 exact</div>
          <div class="m-sub">0.571 F1 · 0.600 FPR</div>
        </td>
        <td>
          <div class="m-main muted">10 / 14 exact</div>
          <div class="m-sub">0.800 F1 · 0.200 FPR</div>
        </td>
        <td>
          <div class="m-main muted">5 / 14 exact</div>
          <div class="m-sub">0.400 F1 · 9 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">OWASP Juice Shop</div>
          <div class="b-sub">13 checks (v20.5.0 Node/SQLite), 57 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">13 / 13 exact</div>
          <div class="m-sub">1.000 F1 · 2 Abst</div>
        </td>
        <td>
          <div class="m-main muted">7 / 13 exact</div>
          <div class="m-sub">0.714 F1 · 0.500 FPR</div>
        </td>
        <td>
          <div class="m-main muted">8 / 13 exact</div>
          <div class="m-sub">0.909 F1 · 0.125 FPR</div>
        </td>
        <td>
          <div class="m-main muted">5 / 13 exact</div>
          <div class="m-sub">0.750 F1 · 6 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">False-positive stress suite</div>
          <div class="b-sub">12 non-vulnerable decoys, 44 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">12 / 12 exact</div>
          <div class="m-sub">0.000 FPR · 0 FP</div>
        </td>
        <td>
          <div class="m-main muted">1 / 12 exact</div>
          <div class="m-sub">0.917 FPR · 11 FP</div>
        </td>
        <td>
          <div class="m-main muted">3 / 12 exact</div>
          <div class="m-sub">0.417 FPR · 5 FP</div>
        </td>
        <td>
          <div class="m-main muted">4 / 12 exact</div>
          <div class="m-sub">0.000 FPR · 10 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">Built-in adversarial suite</div>
          <div class="b-sub">24 scenarios (read &amp; write), 110 reqs</div>
        </td>
        <td class="csni">
          <div class="m-main">24 / 24 exact</div>
          <div class="m-sub">1.000 F1 · 6 Abst</div>
        </td>
        <td>
          <div class="m-main muted">13 / 24 exact</div>
          <div class="m-sub">0.667 F1 · 0.846 FPR</div>
        </td>
        <td>
          <div class="m-main muted">13 / 24 exact</div>
          <div class="m-sub">0.643 F1 · 0.615 FPR</div>
        </td>
        <td>
          <div class="m-main muted">9 / 24 exact</div>
          <div class="m-sub">0.286 F1 · 20 Abst</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">Combined across suites</div>
          <div class="b-sub">24 vulnerable · 67 safe · 91 total</div>
        </td>
        <td class="csni">
          <div class="m-main">91 / 91 exact</div>
          <div class="m-sub">1.000 F1 · 0.000 FPR</div>
        </td>
        <td>
          <div class="m-main muted">35 / 91 exact</div>
          <div class="m-sub">0.475 F1 · 0.791 FPR</div>
        </td>
        <td>
          <div class="m-main muted">52 / 91 exact</div>
          <div class="m-sub">0.638 F1 · 0.343 FPR</div>
        </td>
        <td>
          <div class="m-main muted">27 / 91 exact</div>
          <div class="m-sub">0.387 F1 · 0.015 FPR</div>
        </td>
      </tr>
      <tr>
        <td>
          <div class="b-title">Write rollback verified</div>
          <div class="b-sub">18 mutating checks (4 targets + lab)</div>
        </td>
        <td class="csni">
          <div class="m-main">18 / 18 verified</div>
          <div class="m-sub">cleanup_verified = true</div>
        </td>
        <td>
          <div class="m-main muted">—</div>
          <div class="m-sub">no rollback check</div>
        </td>
        <td>
          <div class="m-main muted">—</div>
          <div class="m-sub">no rollback check</div>
        </td>
        <td>
          <div class="m-main muted">—</div>
          <div class="m-sub">no write oracle</div>
        </td>
      </tr>
    </tbody>
  </table>
  <div class="foot">Note: abstentions (blocked_missing_fact, unresolved_*) are excluded from TN. Real targets contain n=13 vulnerable rows (12 distinct bugs).</div>
</body>
</html>
"""


DECISION_FLOW_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1120px;
    height: 476px;
    background: #ffffff;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
    color: #18181b;
  }
  svg { width: 1120px; height: 476px; display: block; }
  .zone { fill: #fafafa; stroke: #3f3f46; stroke-width: 1.1; rx: 7; ry: 7; }
  .card { fill: #ffffff; stroke: #52525b; stroke-width: 1.1; rx: 6; ry: 6; }
  .card-soft { fill: #eff6ff; stroke: #3b82f6; stroke-width: 1.1; rx: 6; ry: 6; }
  .title { font-size: 13px; font-weight: 600; fill: #18181b; }
  .label { font-size: 12px; font-weight: 500; fill: #18181b; }
  .sub { font-size: 10.5px; fill: #52525b; }
  .mono { font-family: "JetBrains Mono", monospace; font-size: 10px; fill: #1f2937; }
  .wire { fill: none; stroke: #27272a; stroke-width: 1.25; stroke-linejoin: round; }
</style>
</head>
<body>
<svg viewBox="0 0 1120 476" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#27272a"/>
    </marker>
  </defs>

  <rect x="24" y="20" width="1072" height="266" class="zone"/>
  <text x="42" y="46" class="title">4-view read decision cascade (oracle.py)</text>

  <rect x="44" y="72" width="186" height="66" class="card"/>
  <text x="137" y="96" text-anchor="middle" class="label">1. Transport &amp; baseline</text>
  <text x="137" y="114" text-anchor="middle" class="sub">status 502/0, HTML shell,</text>
  <text x="137" y="128" text-anchor="middle" class="sub">or victim GraphQL error</text>

  <rect x="254" y="72" width="186" height="66" class="card"/>
  <text x="347" y="96" text-anchor="middle" class="label">2. Denial &amp; cache</text>
  <text x="347" y="114" text-anchor="middle" class="sub">401/403/404, login redirect,</text>
  <text x="347" y="128" text-anchor="middle" class="sub">GraphQL denial, CDN cache</text>

  <rect x="464" y="72" width="186" height="66" class="card"/>
  <text x="557" y="96" text-anchor="middle" class="label">3. Public &amp; collection</text>
  <text x="557" y="114" text-anchor="middle" class="sub">anon overlap &gt;= 85%,</text>
  <text x="557" y="128" text-anchor="middle" class="sub">multi-subject list, ACL IDs</text>

  <rect x="674" y="72" width="186" height="66" class="card-soft"/>
  <text x="767" y="96" text-anchor="middle" class="label">4. Witness partition</text>
  <text x="767" y="114" text-anchor="middle" class="sub">InfLeaves(R_V) minus</text>
  <text x="767" y="128" text-anchor="middle" class="sub">R_anon U R_A→A</text>

  <rect x="884" y="72" width="192" height="66" class="card-soft"/>
  <text x="980" y="96" text-anchor="middle" class="label">5. Attribution</text>
  <text x="980" y="114" text-anchor="middle" class="sub">exact / skeleton match,</text>
  <text x="980" y="128" text-anchor="middle" class="sub">entropy or self-scope</text>

  <rect x="44" y="182" width="186" height="78" class="card"/>
  <text x="137" y="214" text-anchor="middle" class="mono">unresolved_transport</text>
  <text x="137" y="234" text-anchor="middle" class="mono">blocked_missing_fact</text>

  <rect x="254" y="182" width="186" height="78" class="card"/>
  <text x="347" y="214" text-anchor="middle" class="mono">non_vulnerable_enforced</text>
  <text x="347" y="234" text-anchor="middle" class="mono">unresolved_shared_cache</text>

  <rect x="464" y="182" width="186" height="78" class="card"/>
  <text x="557" y="214" text-anchor="middle" class="mono">public_by_design</text>
  <text x="557" y="234" text-anchor="middle" class="mono">shared_collaborative</text>

  <rect x="674" y="182" width="166" height="78" class="card"/>
  <text x="757" y="214" text-anchor="middle" class="mono">blocked_missing_fact</text>
  <text x="757" y="234" text-anchor="middle" class="sub">(empty or weak W_V)</text>

  <rect x="858" y="182" width="218" height="78" class="card"/>
  <text x="967" y="205" text-anchor="middle" class="mono">confirmed_bola (tier4 / tier3)</text>
  <text x="967" y="224" text-anchor="middle" class="mono">confirmed_bfla (tier3)</text>
  <text x="967" y="243" text-anchor="middle" class="mono">non_vulnerable_self_scoped</text>

  <line x1="230" y1="105" x2="251" y2="105" class="wire" marker-end="url(#arr)"/>
  <line x1="440" y1="105" x2="461" y2="105" class="wire" marker-end="url(#arr)"/>
  <line x1="650" y1="105" x2="671" y2="105" class="wire" marker-end="url(#arr)"/>
  <line x1="860" y1="105" x2="881" y2="105" class="wire" marker-end="url(#arr)"/>

  <line x1="137" y1="138" x2="137" y2="179" class="wire" marker-end="url(#arr)"/>
  <line x1="347" y1="138" x2="347" y2="179" class="wire" marker-end="url(#arr)"/>
  <line x1="557" y1="138" x2="557" y2="179" class="wire" marker-end="url(#arr)"/>
  <line x1="757" y1="138" x2="757" y2="179" class="wire" marker-end="url(#arr)"/>
  <line x1="980" y1="138" x2="980" y2="179" class="wire" marker-end="url(#arr)"/>

  <rect x="24" y="308" width="1072" height="148" class="zone"/>
  <text x="42" y="334" class="title">4-phase write-mutation and rollback cycle (evaluate_write · tier5)</text>

  <rect x="44" y="360" width="220" height="72" class="card"/>
  <text x="154" y="385" text-anchor="middle" class="label">1. Pre-read state</text>
  <text x="154" y="404" text-anchor="middle" class="sub">verify canary c absent in</text>
  <text x="154" y="419" text-anchor="middle" class="sub">victim S_V and peer S_A</text>

  <rect x="298" y="360" width="226" height="72" class="card"/>
  <text x="411" y="385" text-anchor="middle" class="label">2. Attacker write</text>
  <text x="411" y="404" text-anchor="middle" class="sub">send mutation targeting r_V</text>
  <text x="411" y="419" text-anchor="middle" class="sub">deny → non_vulnerable_enforced</text>

  <rect x="558" y="360" width="264" height="72" class="card-soft"/>
  <text x="690" y="385" text-anchor="middle" class="label">3. Post-read predicate</text>
  <text x="690" y="404" text-anchor="middle" class="mono">c in S_V → confirmed_bola_write</text>
  <text x="690" y="420" text-anchor="middle" class="mono">c in S_A → self_scoped · else no-op</text>

  <rect x="856" y="360" width="220" height="72" class="card"/>
  <text x="966" y="385" text-anchor="middle" class="label">4. Mandatory restore</text>
  <text x="966" y="404" text-anchor="middle" class="sub">restore victim / peer baseline</text>
  <text x="966" y="419" text-anchor="middle" class="mono">cleanup_verified = true</text>

  <line x1="264" y1="396" x2="295" y2="396" class="wire" marker-end="url(#arr)"/>
  <line x1="524" y1="396" x2="555" y2="396" class="wire" marker-end="url(#arr)"/>
  <line x1="822" y1="396" x2="853" y2="396" class="wire" marker-end="url(#arr)"/>
</svg>
</body>
</html>
"""


def render_playwright_pngs() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()

        page = browser.new_page(viewport={"width": 1120, "height": 610}, device_scale_factor=2)
        page.set_content(ARCHITECTURE_HTML)
        page.screenshot(path=str(OUT_DIR / "architecture.png"))

        page2 = browser.new_page(viewport={"width": 1020, "height": 540}, device_scale_factor=2)
        page2.set_content(BENCHMARKS_HTML)
        loc = page2.locator("body")
        loc.screenshot(path=str(OUT_DIR / "benchmarks.png"))

        page3 = browser.new_page(viewport={"width": 1120, "height": 476}, device_scale_factor=2)
        page3.set_content(DECISION_FLOW_HTML)
        page3.screenshot(path=str(OUT_DIR / "decision_flow.png"))

        browser.close()


if __name__ == "__main__":
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    render_latex_figures()
    render_playwright_pngs()
    print("wrote", OUT_DIR)
