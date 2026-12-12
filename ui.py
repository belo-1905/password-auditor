"""The single-page interface for the password auditor (served on 127.0.0.1)."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password Auditor</title>
<style>
  :root {
    --bg: #0a0e13; --panel: #111823; --panel-2: #16202d; --line: #22303f;
    --text: #e7eef6; --muted: #93a4b8; --accent: #3ddc97;
    --warn: #f5b642; --bad: #f2545b; --radius: 14px;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: var(--bg); color: var(--text); }
  body {
    font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: clamp(16px, 4vw, 40px) clamp(14px, 4vw, 40px) 56px;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 880px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; gap: 10px 14px; align-items: center; margin-bottom: 8px; }
  .mark { font-weight: 700; letter-spacing: -0.02em; font-size: clamp(20px, 4.6vw, 26px); }
  .mark span { color: var(--accent); }
  .badge {
    font-size: 12px; letter-spacing: 0.02em; color: var(--muted);
    border: 1px solid var(--line); border-radius: 999px; padding: 3px 10px; background: var(--panel);
  }
  .lede { color: var(--muted); margin: 0 0 22px; max-width: 60ch; font-size: 15px; }
  .card {
    background: var(--panel); border: 1px solid var(--line);
    border-radius: var(--radius); padding: clamp(14px, 3vw, 22px);
  }
  label.field { display: block; font-size: 13px; color: var(--muted); margin-bottom: 8px; letter-spacing: 0.04em; text-transform: uppercase; }
  .input-row { display: flex; gap: 8px; }
  input[type=password], input[type=text] {
    flex: 1; min-width: 0; background: var(--bg); color: var(--text);
    border: 1px solid var(--line); border-radius: 10px; padding: 13px 14px;
    font: 16px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  input:focus { outline: 2px solid rgba(61,220,151,0.45); outline-offset: 1px; border-color: var(--accent); }
  button {
    font: inherit; font-size: 15px; border-radius: 10px; border: 1px solid var(--line);
    background: var(--panel-2); color: var(--text); padding: 12px 14px; cursor: pointer;
  }
  button.primary { background: var(--accent); color: #04140d; border-color: var(--accent); font-weight: 600; }
  button:hover { filter: brightness(1.08); }
  .meter { display: grid; grid-template-columns: repeat(5, 1fr); gap: 6px; margin: 18px 0 10px; }
  .meter i { height: 8px; border-radius: 99px; background: var(--panel-2); transition: background 180ms ease; }
  .verdict { display: flex; flex-wrap: wrap; align-items: baseline; gap: 10px; }
  .verdict strong { font-size: clamp(20px, 5vw, 26px); letter-spacing: -0.01em; }
  .verdict .sub { color: var(--muted); font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-top: 18px; }
  .stat { background: var(--panel-2); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
  .stat dt { font-size: 12px; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; margin: 0 0 4px; }
  .stat dd { margin: 0; font: 600 17px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
  h2 { font-size: 13px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); margin: 26px 0 10px; font-weight: 600; }
  ul.list { margin: 0; padding: 0; list-style: none; display: grid; gap: 8px; }
  ul.list li { background: var(--panel-2); border: 1px solid var(--line); border-left: 3px solid var(--line); border-radius: 10px; padding: 10px 12px; font-size: 15px; }
  ul.list.fix li { border-left-color: var(--accent); }
  ul.list.risk li { border-left-color: var(--warn); }
  table { width: 100%; border-collapse: collapse; font-size: 15px; }
  th, td { text-align: left; padding: 9px 0; border-bottom: 1px solid var(--line); }
  th { color: var(--muted); font-weight: 500; font-size: 13px; }
  td:last-child, th:last-child { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .breach { margin-top: 16px; border-radius: 12px; padding: 12px 14px; font-size: 15px; border: 1px solid var(--line); background: var(--panel-2); }
  .breach.hit { border-color: rgba(242,84,91,0.5); background: rgba(242,84,91,0.09); }
  .breach.clear { border-color: rgba(61,220,151,0.4); background: rgba(61,220,151,0.07); }
  .hidden { display: none !important; }
  footer { margin-top: 30px; color: var(--muted); font-size: 13px; line-height: 1.6; border-top: 1px solid var(--line); padding-top: 16px; }
  footer strong { color: var(--text); font-weight: 600; }
  @media (max-width: 520px) {
    .input-row { flex-wrap: wrap; }
    .input-row input { flex: 1 1 100%; }
    #toggle { flex: 0 0 auto; }
    #go { flex: 1 1 auto; }
    td:last-child, th:last-child { text-align: left; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="mark">pass<span>audit</span></div>
    <div class="badge">Defensive tool &middot; educational use only</div>
  </header>
  <p class="lede">Estimate how long an attacker needs to guess a password, see which patterns make it weak, and check whether it already appears in a known data breach. Everything runs locally: the password is hashed in memory and only a five-character hash prefix is sent for the breach lookup.</p>

  <section class="card">
    <label class="field" for="pw">Password to audit</label>
    <div class="input-row">
      <input id="pw" type="password" autocomplete="off" spellcheck="false" placeholder="Type a password you own">
      <button id="toggle" type="button">Show</button>
      <button id="go" class="primary" type="button">Audit</button>
    </div>
    <div class="meter" id="meter"><i></i><i></i><i></i><i></i><i></i></div>
    <div class="verdict"><strong id="label">&mdash;</strong><span class="sub" id="sub">Waiting for input</span></div>
    <div id="breach" class="breach hidden"></div>
    <div id="results" class="hidden">
      <dl class="grid" id="stats"></dl>
      <h2>What weakens it</h2>
      <ul class="list risk" id="findings"></ul>
      <h2>Time to crack</h2>
      <table><thead><tr><th>Attacker</th><th>Time</th></tr></thead><tbody id="crack"></tbody></table>
      <h2>What to do instead</h2>
      <ul class="list fix" id="fixes"></ul>
    </div>
  </section>

  <footer>
    <strong>For educational and defensive use only.</strong> Use this on accounts and passwords you own or are authorised to assess. No password is stored, logged or sent anywhere: the breach check sends only the first five characters of a SHA-1 hash to the Pwned Passwords range API, and the comparison happens on this machine.
  </footer>
</div>
<script>
const COLORS = ["#f2545b", "#f2545b", "#f5b642", "#8fd694", "#3ddc97"];
const $ = (id) => document.getElementById(id);
const pw = $("pw");

$("toggle").onclick = () => {
  const hidden = pw.type === "password";
  pw.type = hidden ? "text" : "password";
  $("toggle").textContent = hidden ? "Hide" : "Show";
};

function stat(dt, dd) {
  return `<div class="stat"><dt>${dt}</dt><dd>${dd}</dd></div>`;
}

function render(r) {
  const bars = $("meter").children;
  for (let i = 0; i < bars.length; i++) {
    bars[i].style.background = i <= r.score ? COLORS[r.score] : "var(--panel-2)";
  }
  $("label").textContent = r.label;
  $("label").style.color = COLORS[r.score];
  $("sub").textContent = r.breach.checked
    ? (r.breach.count ? "Exposed in known breaches" : "Not found in known breaches")
    : "Breach lookup unavailable (offline)";

  const b = $("breach");
  b.className = "breach " + (r.breach.count ? "hit" : r.breach.checked ? "clear" : "");
  b.textContent = r.breach.count
    ? `This password appears ${r.breach.count.toLocaleString()} times in the Pwned Passwords corpus. Treat it as public and change it wherever it is used.`
    : r.breach.checked
      ? "Not found in the Pwned Passwords corpus. That is good, not proof: a unique password is what keeps it that way."
      : (r.breach.error || "Breach lookup skipped.");

  $("stats").innerHTML =
    stat("Entropy", r.entropy_bits.toFixed(1) + " bits") +
    stat("Guesses needed", r.guesses < 1e6
      ? Math.round(r.guesses).toLocaleString()
      : r.guesses.toExponential(2).replace("e+", " x 10^")) +
    stat("Length", r.password_length + " chars") +
    stat("Character set", r.charset_size + " symbols");

  $("findings").innerHTML = (r.findings.length ? r.findings : ["No obvious weak pattern"])
    .map((f) => `<li>${f}</li>`).join("");
  $("crack").innerHTML = Object.entries(r.crack_times)
    .map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join("");
  $("fixes").innerHTML = r.suggestions.map((s) => `<li>${s}</li>`).join("");
  $("results").classList.remove("hidden");
}

let timer = null;
async function audit() {
  const value = pw.value;
  if (!value) { $("results").classList.add("hidden"); $("label").textContent = "\u2014"; return; }
  const res = await fetch("/api/audit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: value })
  });
  if (!res.ok) { $("sub").textContent = "Audit failed: " + res.status; return; }
  render(await res.json());
}

pw.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(audit, 250); });
pw.addEventListener("keydown", (e) => { if (e.key === "Enter") { clearTimeout(timer); audit(); } });
$("go").onclick = audit;
</script>
</body>
</html>
"""
