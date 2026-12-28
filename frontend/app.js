"use strict";
const $ = (id) => document.getElementById(id);
const order = ["bad", "warn", "unknown", "ok", "info"];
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

let checked = { input: "" }; // un objet neuf par résultat affiché
let findings = [];
const rank = { "": 0, safe: 1, caution: 2, danger: 3 };

function setVerdict(r) {
  $("panel").dataset.verdict = r.verdict;
  $("headline").textContent = r.headline;
  $("summary").textContent = r.summary;
}

function setFindings(list) {
  findings = list;
  const sorted = [...list].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  $("findings").replaceChildren(...sorted.map((f) => {
    const li = el("li");
    li.className = f.level;
    li.append(icon(f.level), el("h2", f.title), el("p", f.detail));
    return li;
  }));
}

function row(...cells) {
  const tr = el("tr");
  tr.append(...cells.map((c) => el("td", c)));
  return tr;
}

function resetFollow() {
  $("follow").disabled = false;
  $("follow").textContent = "Ouvrir et analyser la page";
}

function show(r) {
  $("confirm").close(); // la question portait sur le résultat précédent
  setVerdict(r);
  $("prefix").textContent = r.prefix;
  $("domain").textContent = r.domain;
  $("ascii").hidden = !r.ascii;
  $("ascii").textContent = "Forme technique : " + r.ascii;
  setFindings(r.findings);
  $("list-rows").replaceChildren(...r.lists.map((x) => {
    const tr = row(x.title, "");
    tr.className = x.level;
    tr.lastChild.append(icon(x.level), x.detail);
    return tr;
  }));
  $("lists").hidden = !r.lists.length;
  $("rows").replaceChildren(...r.records.map((x) => row(x.type, x.value)));
  $("records").hidden = !r.records.length;
  $("main").hidden = !r.findings.length && !r.records.length;
  const online = r.verdict !== "absent" && r.verdict !== "failed";
  $("page").hidden = $("subs").hidden = !online;
  $("trail").hidden = true;
  resetFollow();
  $("follow").hidden = $("follow-note").hidden = false;
  $("subs").open = false;
  $("subs-note").textContent = "";
  $("subs-table").hidden = true;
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
    const input = $("input").value;
    const r = await window.go.main.App.Check(input);
    if (r.error) $("error").textContent = r.error;
    else {
      checked = { input };
      show(r);
    }
  } catch {
    $("error").textContent = "La vérification s'est interrompue. Relancez-la.";
  } finally {
    button.disabled = false;
    button.textContent = "Vérifier";
    document.body.classList.remove("busy");
  }
});

// Une réponse tardive ne doit pas s'afficher sous un autre domaine.
async function forCurrent(call, done, failed) {
  const mine = checked;
  try {
    const r = await call(mine.input);
    if (mine === checked) done(r);
  } catch {
    if (mine === checked) failed();
  }
}

async function follow() {
  const button = $("follow");
  button.disabled = true;
  button.textContent = "Analyse…";
  await forCurrent((x) => window.go.main.App.Follow(x), (r) => {
    $("steps").replaceChildren(...r.steps.map((s) => el("li", s)));
    $("trail-error").textContent = r.error;
    $("next").hidden = !r.moved;
    $("next").dataset.url = r.steps[r.steps.length - 1] || "";
    $("trail").hidden = false;
    $("follow").hidden = $("follow-note").hidden = true;
    setFindings([...findings, ...r.findings]);
    if (rank[r.verdict] > rank[$("panel").dataset.verdict]) setVerdict(r);
    resetFollow();
  }, () => { resetFollow(); $("follow-note").textContent = "L'analyse s'est interrompue. Relancez-la."; });
}

$("follow").addEventListener("click", () => {
  if ($("panel").dataset.verdict === "danger") $("confirm").showModal();
  else follow();
});
$("confirm-no").addEventListener("click", () => $("confirm").close());
$("confirm-yes").addEventListener("click", () => { $("confirm").close(); follow(); });

$("next").addEventListener("click", () => {
  $("input").value = $("next").dataset.url;
  $("form").requestSubmit();
});

$("subs").addEventListener("toggle", () => {
  if (!$("subs").open || $("subs-note").textContent) return;
  $("subs-note").textContent = "Recherche dans les registres publics de certificats…";
  forCurrent((x) => window.go.main.App.Subdomains(x), (r) => {
    if (r.error) {
      $("subs-note").textContent = r.error;
      return;
    }
    const shown = r.names.length < r.total ? ` Les ${r.names.length} premiers sont affichés.` : "";
    const partial = r.partial ? " Un des deux registres n'a pas répondu." : "";
    $("subs-note").textContent = r.total
      ? `${r.total} sous-domaine${r.total > 1 ? "s" : ""} trouvé${r.total > 1 ? "s" : ""}.${shown}${partial} D'autres peuvent exister sans apparaître ici.`
      : `Aucun sous-domaine trouvé.${partial} Il peut en exister sans qu'ils apparaissent ici.`;
    $("subs-rows").replaceChildren(...r.names.flatMap((n) => {
      const types = [...new Set(n.records.map((x) => x.type))];
      if (!types.length) return [row(n.name, "", n.unknown ? "Le DNS n'a pas répondu" : "Aucune adresse actuellement")];
      return types.map((t, i) => row(i ? "" : n.name, t, n.records.filter((x) => x.type === t).map((x) => x.value).join(", ")));
    }));
    $("subs-table").hidden = !r.names.length;
  }, () => { $("subs-note").textContent = "La recherche s'est interrompue. Relancez la vérification."; });
});

$("open-keys").addEventListener("click", async () => {
  $("keys-error").textContent = "";
  try {
    const k = await window.go.main.App.LoadKeys();
    $("key-urlhaus").value = k.urlhaus;
    $("key-google").value = k.safeBrowsing;
  } catch {
    $("keys-error").textContent = "Les clés enregistrées sont illisibles. Saisissez-les à nouveau.";
  }
  $("keys").showModal();
});

$("keys-close").addEventListener("click", () => $("keys").close());

$("keys-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await window.go.main.App.SaveKeys({ urlhaus: $("key-urlhaus").value, safeBrowsing: $("key-google").value });
    $("keys").close();
    // Relance la vérification affichée : le résultat des nouvelles clés se voit tout de suite.
    if (checked.input) {
      $("input").value = checked.input;
      $("form").requestSubmit();
    }
  } catch (e) {
    $("keys-error").textContent = String(e);
  }
});
