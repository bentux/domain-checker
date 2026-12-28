"use strict";
const $ = (id) => document.getElementById(id);
const order = ["bad", "warn", "unknown", "ok", "info"];

// say affiche un texte { fr, en } et le retient, pour pouvoir changer de langue sans rien relancer.
// Tout texte venant du réseau passe par textContent, jamais par du HTML.
let lang = "en";
const said = new WeakMap();
function say(e, text) {
  said.set(e, text);
  e.dataset.t = "";
  e.textContent = text ? text[lang] : "";
  return e;
}

function setLang(l) {
  lang = document.documentElement.lang = l;
  for (const e of document.querySelectorAll("[data-t]")) e.textContent = said.get(e)?.[l] ?? "";
  for (const b of $("lang").children) b.setAttribute("aria-pressed", b.value === l);
  $("input").placeholder = l === "fr" ? "exemple.fr" : "example.com";
}

for (const e of document.querySelectorAll("[data-t]")) say(e, ui[e.dataset.t]);
// shortcut: choix gardé par WebView2, donc par nom d'exe ; à mettre à côté des clés si l'oubli après renommage gêne.
const saved = localStorage.getItem("lang");
setLang(["fr", "en"].includes(saved) ? saved : navigator.language.startsWith("fr") ? "fr" : "en");
$("lang").addEventListener("click", (event) => {
  if (!event.target.value) return;
  setLang(event.target.value);
  localStorage.setItem("lang", lang);
});

function el(tag, text) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
}

function icon(level) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("role", "img");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#i-" + level);
  svg.append(say(document.createElementNS(ns, "title"), ui[level]), use);
  return svg;
}

let checked = { input: "" }; // un objet neuf par résultat affiché
let findings = [];
const rank = { "": 0, safe: 1, caution: 2, danger: 3 };

function setVerdict(r) {
  $("panel").dataset.verdict = r.verdict;
  say($("headline"), r.headline);
  say($("summary"), r.summary);
}

function setFindings(list) {
  findings = list;
  const sorted = [...list].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  $("findings").replaceChildren(...sorted.map((f) => {
    const li = el("li");
    li.className = f.level;
    li.append(icon(f.level), say(el("h2"), f.title), say(el("p"), f.detail));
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
  say($("follow"), ui.follow);
  say($("follow-note"), ui.followNote);
}

function show(r) {
  $("confirm").close(); // la question portait sur le résultat précédent
  setVerdict(r);
  $("prefix").textContent = r.prefix;
  $("domain").textContent = r.domain;
  $("ascii").hidden = !r.ascii;
  say($("ascii"), { fr: "Forme technique : " + r.ascii, en: "Technical form: " + r.ascii });
  setFindings(r.findings);
  $("list-rows").replaceChildren(...r.lists.map((x) => {
    const tr = row(x.title.fr, "");
    tr.className = x.level;
    tr.lastChild.append(icon(x.level), say(el("span"), x.detail));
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
  say($("subs-note"), null);
  $("subs-table").hidden = true;
  window.scrollTo(0, 0);
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("submit");
  if (button.disabled) return;
  button.disabled = true;
  say(button, ui.checking);
  say($("error"), null);
  document.body.classList.add("busy");
  try {
    const input = $("input").value;
    const r = await window.go.main.App.Check(input);
    if (r.error.fr) say($("error"), r.error);
    else {
      checked = { input };
      show(r);
    }
  } catch {
    say($("error"), ui.checkFailed);
  } finally {
    button.disabled = false;
    say(button, ui.submit);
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
  say(button, ui.analyzing);
  await forCurrent((x) => window.go.main.App.Follow(x), (r) => {
    $("steps").replaceChildren(...r.steps.map((s) => el("li", s)));
    say($("trail-error"), r.error);
    $("next").hidden = !r.moved;
    $("next").dataset.url = r.steps[r.steps.length - 1] || "";
    $("trail").hidden = false;
    $("follow").hidden = $("follow-note").hidden = true;
    setFindings([...findings, ...r.findings]);
    if (rank[r.verdict] > rank[$("panel").dataset.verdict]) setVerdict(r);
    resetFollow();
  }, () => { resetFollow(); say($("follow-note"), ui.followFailed); });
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
  say($("subs-note"), ui.searching);
  forCurrent((x) => window.go.main.App.Subdomains(x), (r) => {
    if (r.error.fr) {
      say($("subs-note"), r.error);
      return;
    }
    const more = r.names.length < r.total, many = r.total > 1 ? "s" : "";
    say($("subs-note"), {
      fr: (r.total ? `${r.total} sous-domaine${many} trouvé${many}.` : "Aucun sous-domaine trouvé.")
        + (more ? ` Les ${r.names.length} premiers sont affichés.` : "")
        + (r.partial ? " Un des deux registres n'a pas répondu." : "")
        + (r.total ? " D'autres peuvent" : " Il peut en") + " exister sans apparaître ici.",
      en: (r.total ? `${r.total} subdomain${many} found.` : "No subdomain found.")
        + (more ? ` The first ${r.names.length} are shown.` : "")
        + (r.partial ? " One of the two logs did not answer." : "")
        + (r.total ? " Others" : " Some") + " may exist without appearing here.",
    });
    $("subs-rows").replaceChildren(...r.names.flatMap((n) => {
      const types = [...new Set(n.records.map((x) => x.type))];
      if (!types.length) {
        const tr = row(n.name, "", "");
        say(tr.lastChild, n.unknown ? ui.noAnswer : ui.noAddress);
        return [tr];
      }
      return types.map((t, i) => row(i ? "" : n.name, t, n.records.filter((x) => x.type === t).map((x) => x.value).join(", ")));
    }));
    $("subs-table").hidden = !r.names.length;
  }, () => { say($("subs-note"), ui.subsFailed); });
});

$("open-keys").addEventListener("click", async () => {
  say($("keys-error"), null);
  try {
    const k = await window.go.main.App.LoadKeys();
    $("key-urlhaus").value = k.urlhaus;
    $("key-google").value = k.safeBrowsing;
  } catch {
    say($("keys-error"), ui.keysUnreadable);
  }
  $("keys").showModal();
});

$("keys-close").addEventListener("click", () => $("keys").close());

$("keys-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const refused = await window.go.main.App.SaveKeys({ urlhaus: $("key-urlhaus").value, safeBrowsing: $("key-google").value });
    if (refused.fr) {
      say($("keys-error"), refused);
      return;
    }
    $("keys").close();
    // Relance la vérification affichée : le résultat des nouvelles clés se voit tout de suite.
    if (checked.input) {
      $("input").value = checked.input;
      $("form").requestSubmit();
    }
  } catch {
    say($("keys-error"), ui.keysFailed);
  }
});
