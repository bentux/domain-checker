"use strict";
const $ = (id) => document.getElementById(id);
const order = ["bad", "warn", "unknown", "info", "ok"];
const spoken = { bad: "Danger", warn: "Attention", unknown: "Inconnu", info: "Information", ok: "Conforme" };

// Tout texte venant du réseau passe par textContent, jamais par du HTML.
function el(tag, text) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
}

function icon(level) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", spoken[level]);
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#i-" + level);
  svg.append(use);
  return svg;
}

function show(r) {
  $("panel").dataset.verdict = r.verdict;
  $("prefix").textContent = r.prefix;
  $("domain").textContent = r.domain;
  $("ascii").hidden = !r.ascii;
  $("ascii").textContent = "Forme technique : " + r.ascii;
  $("headline").textContent = r.headline;
  $("summary").textContent = r.summary;

  const sorted = [...r.findings].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  $("findings").replaceChildren(...sorted.map((f) => {
    const li = el("li");
    li.className = f.level;
    li.append(icon(f.level), el("h2", f.title), el("p", f.detail));
    return li;
  }));
  $("rows").replaceChildren(...r.records.map((x) => {
    const tr = el("tr");
    tr.append(el("td", x.type), el("td", x.value));
    return tr;
  }));
  $("records").hidden = !r.records.length;
  $("main").hidden = !r.findings.length && !r.records.length;
  window.scrollTo(0, 0);
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("submit");
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = "Vérification…";
  $("error").textContent = "";
  document.body.classList.add("busy");
  try {
    const r = await window.go.main.App.Check($("input").value);
    if (r.error) $("error").textContent = r.error;
    else show(r);
  } catch {
    $("error").textContent = "La vérification s'est interrompue. Relancez-la.";
  } finally {
    button.disabled = false;
    button.textContent = "Vérifier";
    document.body.classList.remove("busy");
  }
});
