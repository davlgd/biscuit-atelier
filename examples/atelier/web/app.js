"use strict";
const $ = (s) => document.querySelector(s);
const all = (s) => [...document.querySelectorAll(s)];
const text = (s, value) => ($(s).textContent = value);
const algorithm = (id) =>
  ({ ed25519: "Ed25519", p256: "ECDSA P-256", p384: "ECDSA P-384" })[id] || "";
const suiteLabel = (id) => algorithm(id) ? " · " + algorithm(id) : "";
const rules = {
  team: "Lecture et enregistrement",
  reader: "Lecture seule",
  window: "Fenêtre ouverte",
  saved: "Mesure requise",
  A: "Station A",
  B: "Station B",
};
const explanation = {
  team: "Retire le droit d’ouvrir la fenêtre.",
  reader: "Retire toute autre opération.",
  window: "Exige une fenêtre de 30 s déjà ouverte.",
  saved: "Exige une mesure en mémoire.",
  A: "Utilisable uniquement sur A.",
  B: "Utilisable uniquement sur B.",
};
const reasons = {
  duplicate: "Restriction déjà présente",
  station: "Station incompatible",
  empty: "Ne laisserait aucun droit",
  unchanged: "Ne réduit pas les droits",
  unknown: "Règle non reconnue",
};
const labels = {
  read: "lire",
  record: "enregistrer",
  open: "ouvrir la fenêtre",
};
let phase = "issue",
  pending = null,
  snapshot = null;
const ops = {
  read: "Lecture",
  record: "Enregistrement",
  open: "Ouverture",
  loop: "Lecture HTTP",
  revoke: "Révocation",
  clear: "Effacement",
};
const names = {
  allow: "Autorisé",
  deny: "Refusé",
  revoked: "Révoqué",
  stored: "Révoqué",
  duplicate: "Déjà révoqué",
  cleared: "Liste effacée",
  full: "Capacité atteinte",
  invalid: "Jeton invalide",
  sensor: "Capteur indisponible",
  error: "Erreur",
  storage: "Stockage indisponible",
};
const nodes = [],
  revoked = new Set();
let current = null,
  busy = false,
  until = 0,
  tour = null,
  connected = false;
const create = (tag, value) => {
  const el = document.createElement(tag);
  el.textContent = value;
  return el;
};
const last = (n) => n.blocks.at(-1).id;
const reference = (node, id = last(node)) =>
  node.algorithm === "ed25519" ? id.slice(0, 16) : id.slice(-16);
const listed = (b) => revoked.has(b.id) || revoked.has(b.equivalent);
const blocked = (n) => n.blocks.some(listed);
const temp = (n) => (n / 10).toFixed(1).replace(".", ",") + " °C";
function alertUser(message) {
  text("#alert", message);
  $("#alert").hidden = !message;
}
async function request(action, data = {}) {
  const response = await fetch("/api", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Atelier": "1" },
    body: JSON.stringify({ action, ...data }),
  });
  if (!response.ok)
    throw Error(
      response.status === 400
        ? "Requête refusée. Vérifie le jeton, les droits et la limite de six blocs."
        : response.status === 409
          ? "Une autre opération est en cours."
          : "Liaison indisponible. Résultat inconnu, relis la station avant de réessayer.",
    );
  return response.json();
}
function run(fn) {
  return async () => {
    if (busy) return;
    busy = true;
    alertUser("");
    controls();
    try {
      if (pending) await pending;
      await fn();
    } catch (e) {
      alertUser(
        e instanceof TypeError
          ? "Communication interrompue. Vérifie la station avant de réessayer."
          : e.message,
      );
    } finally {
      busy = false;
      controls();
    }
  };
}
function controls() {
  for (const b of all("button")) b.disabled = busy;
  for (const b of all("[data-step]")) {
    b.disabled = busy || (!current && b.dataset.step !== "issue");
    if (b.dataset.step === phase) b.setAttribute("aria-current", "step");
    else b.removeAttribute("aria-current");
  }
  $("#tree").disabled = busy;
  $("#algorithm").disabled = busy;
  $("#seal").disabled = busy || !current || current.sealed;
  for (const b of all("[data-rule]")) {
    const key = b.dataset.rule;
    const why = current?.profile.disabled[key];
    b.disabled =
      busy ||
      !current ||
      current.sealed ||
      blocked(current) ||
      current.blocks.length >= 6 ||
      Boolean(why);
    b.lastChild.textContent = why ? reasons[why] : explanation[key];
  }
  for (const b of all("[data-op],#loop,#revoke,#compare"))
    b.disabled = busy || !current || !connected;
  $("#clear").disabled = busy || !connected;
  $("#issue").disabled = busy || !$("fieldset input:checked");
  $("#next").disabled = busy || !connected;
}
function setPhase(value) {
  phase = value;
  for (const b of all("[data-step]"))
    $("#" + b.dataset.step + "-panel").hidden = b.dataset.step !== value;
  controls();
}
for (const button of all("[data-step]"))
  button.onclick = () => setPhase(button.dataset.step);
$("#proceed").onclick = () => setPhase("share");
$("#parent").onclick = () => select(current.parent);
$("#tree").onchange = () => select(nodes[Number($("#tree").value)]);
function drawTree() {
  const tree = $("#tree");
  tree.replaceChildren();
  function branch(parent, depth) {
    for (const node of nodes.filter((n) => n.parent === parent)) {
      const opt = create(
        "option",
        "\u00a0\u00a0".repeat(depth) +
          (depth ? "↳ " : "") +
          node.name + suiteLabel(node.algorithm) +
          (node.sealed ? " · scellé" : "") +
          (blocked(node) ? " · révoqué" : "") +
          " · " +
          reference(node).slice(0, 8),
      );
      opt.value = String(nodes.indexOf(node));
      opt.selected = node === current;
      tree.append(opt);
      branch(node, depth + 1);
    }
  }
  branch(null, 0);
}
function select(node, move = true) {
  current = node;
  text("#comparison", "");
  drawTree();
  $("#choice").hidden = false;
  $("#parent").hidden = !node.parent;
  if (move) $("#chain").open = false;
  if ($("#status").textContent === "En attente")
    text("#detail", "Choisis une action pour tester les droits de ce jeton.");
  text("#target", "Jeton actif · " + node.name + suiteLabel(node.algorithm));
  text(
    "#meta",
    node.blocks.length +
      (node.blocks.length === 1 ? " bloc signé · " : " blocs signés · ") +
      (node.sealed ? "scellé" : "ouvert") +
      " · " +
      node.bytes +
      " o",
  );
  const profile = node.profile;
  text(
    "#rights",
    profile.known
      ? "Droits conservés · " + profile.rights.map((k) => labels[k]).join(", ")
      : "Consulte les blocs signés de ce jeton importé.",
  );
  text(
    "#conditions",
    blocked(node)
      ? "Branche révoquée"
      : profile.checks
          .filter((k) => !["team", "reader"].includes(k))
          .map((k) => rules[k])
          .join(" · "),
  );
  text(
    "#limit",
    node.sealed
      ? "Cette copie est scellée. Sélectionne un jeton ouvert pour continuer."
      : blocked(node)
        ? "La station a révoqué cette branche."
        : !profile.known
          ? "Cette chaîne sort du modèle de l’Atelier. Choisis une autre branche."
          : node.blocks.length === 6
            ? "Limite de six blocs atteinte."
            : "Chaque choix ajoute un bloc à une copie du jeton actif. Le parent garde ses droits. Pour créer une autre branche, resélectionne le parent.",
  );
  text(
    "#save",
    node.sealed ? "Exporter la copie scellée" : "Exporter le jeton ouvert",
  );
  $("#blocks").replaceChildren();
  node.blocks.forEach(({ source, id }, i) => {
    const block = create("details", "");
    block.open = i === node.blocks.length - 1 || i === 0;
    block.append(
      create(
        "summary",
        (i ? "Bloc " + i : "Autorité") +
          " · " +
          reference(node, id).slice(0, 10) +
          (listed(node.blocks[i]) ? " · révoqué" : ""),
      ),
      create("pre", source.trim()),
    );
    $("#blocks").append(block);
  });
  if (move) setPhase(node.sealed ? "share" : "restrict");
  else controls();
  renderActivity();
}
async function make(action, data, label, parent = null) {
  if (nodes.length >= 64)
    throw Error(
      "64 jetons dans cet onglet. Exporte tes jetons puis recharge la page.",
    );
  const token = await request(action, data);
  if (action === "inspect" || action === "seal") {
    const previous = nodes.find(
      (n) =>
        n.token === token.token ||
        (token.sealed &&
          n.sealed &&
          n.blocks.length === token.blocks.length &&
          n.blocks.every((b, i) => b.id === token.blocks[i].id)),
    );
    if (previous) {
      select(previous);
      return previous;
    }
  }
  if (action === "inspect") {
    const ancestor = token.blocks.at(-2)?.id;
    parent =
      nodes.find((n) => !n.sealed && last(n) === last(token) && token.sealed) ||
      nodes.find((n) => !n.sealed && last(n) === ancestor) ||
      null;
  }
  const node = {
    ...token,
    parent,
    name: "N° " + (nodes.length + 1) + " · " + label,
  };
  nodes.push(node);
  select(node);
  return node;
}
const issue = (rights) => make("issue", { rights, algorithm: $("#algorithm").value }, "Autorité");
const append = (parent, rule) =>
  make("append", { rule, token: parent.token }, rules[rule], parent);
function save(sealed) {
  if (
    !sealed &&
    !current.sealed &&
    !confirm(
      "Ce fichier permet de déléguer les droits du jeton. Le conserver en privé ?",
    )
  )
    return;
  const a = document.createElement("a");
  a.download =
    "biscuit-" +
    reference(current).slice(0, 10) +
    (sealed || current.sealed ? "-sealed" : "-open") +
    ".biscuit";
  a.href = URL.createObjectURL(
    new Blob([sealed ? current.share : current.token], { type: "text/plain" }),
  );
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
$("#issue").onclick = run(() =>
  issue(all("fieldset input:checked").map((c) => c.value)),
);
$("fieldset").onchange = controls;
for (const [rule, label] of Object.entries(rules)) {
  const b = create("button", "");
  b.append(create("strong", label), create("span", explanation[rule]));
  b.dataset.rule = rule;
  // Re-selecting a parent deliberately creates a separate, revocable sibling.
  b.onclick = run(() => append(current, rule));
  $("#rules").append(b);
}
$("#seal").onclick = run(() =>
  make("seal", { token: current.token }, "Copie", current),
);
$("#save").onclick = () => save(false);
$("#sealed").onclick = () => save(true);
$("#import").onclick = () => $("#input").click();
$("#input").onchange = run(async () => {
  const file = $("#input").files[0];
  $("#input").value = "";
  if (!file) return;
  if (file.size > 2050) throw Error("Fichier trop grand.");
  await make("inspect", { token: (await file.text()).trim() }, "Import");
});
async function share() {
  const d = await request("transfer", { token: current.share });
  $("#wifi").src = d.wifi;
  $("#url").src = d.url;
  text("#ssid", d.ssid);
  text("#password", d.password);
  text(
    "#sharing",
    current.name + suiteLabel(current.algorithm) +
      " · Tous les droits et restrictions ci-dessous sont transmis.",
  );
  text("#scope", current.blocks.map((b) => b.source.trim()).join("\n"));
  $("#phone").showModal();
}
$("#qr").onclick = run(share);
$("#reader").onclick = run(async () => {
  await issue(["read"]);
  await share();
});
$("#close").onclick = () => $("#phone").close();
$("#phone").onclose = () => {
  for (const id of ["#wifi", "#url"]) $(id).removeAttribute("src");
  text("#password", "");
};
function windowLabel() {
  if (!connected) return text("#window", "État inconnu");
  const seconds = Math.ceil((until - performance.now()) / 1000);
  text(
    "#window",
    seconds > 0 ? "Ouverte · " + seconds + " s" : "Fenêtre fermée",
  );
}
setInterval(windowLabel, 250);
function connection(d, loop) {
  connected = true;
  text("#info", "USB · Station " + d.station);
  $("#info").classList.add("ok");
  text("#station", "Station " + d.station);
  until = performance.now() + d.window;
  windowLabel();
  if (loop) return;
  if (d.fault) text("#entries", "Stockage indisponible. Accès bloqué.");
  else text("#entries", d.entries + " / 16 révocations persistantes");
}
async function board(op, node = current) {
  const token = op === "info" ? "" : op === "clear" ? "CLEAR" : node.share;
  if (
    op === "revoke" &&
    !confirm(
      "Révoquer " +
        node.name +
        " et tous les jetons qui contiennent son dernier bloc, y compris les copies ?",
    )
  )
    return null;
  if (
    op === "clear" &&
    prompt(
      "Tous les jetons révoqués sur la carte pourront servir à nouveau. Saisis CLEAR pour confirmer.",
    ) !== "CLEAR"
  )
    return null;
  let d;
  try {
    d = await request(op, { token });
  } catch (e) {
    connected = false;
    windowLabel();
    $("#result").className = "";
    text("#op", "Liaison interrompue");
    text("#status", "État inconnu");
    text("#detail", "Relis la station avant de réessayer.");
    text("#entries", "Liste indisponible");
    staleActivity();
    text("#info", "Reconnecter USB");
    $("#info").classList.remove("ok");
    throw e;
  }
  connection(d, op === "loop");
  if (op === "info") {
    $("#pair").hidden = !d.paired;
    await refreshActivity();
    return d;
  }
  const status = d.status,
    ok = ["allow", "stored", "cleared", "duplicate"].includes(status);
  if (["stored", "duplicate"].includes(status)) revoked.add(last(node));
  if (status === "cleared") revoked.clear();
  if (current) select(current, false);
  const title = op === "clear" ? "USB" : node.name;
  const result = names[status] || "Décision inconnue";
  text("#op", title + " · " + ops[op] + suiteLabel(d.alg));
  text("#status", result);
  $("#result").className = ok ? "success" : "failure";
  let detail =
    {
      revoked: "Un bloc de la chaîne est révoqué.",
      stored: "La branche est bloquée, même après redémarrage.",
      duplicate: "Cette branche est déjà bloquée.",
      cleared: "Les révocations sont effacées et la fenêtre est fermée.",
      deny: d.failed
        ? "Restriction du jeton non satisfaite."
        : "Le droit demandé est absent.",
    }[status] || "Action non confirmée.";
  if (status === "allow")
    detail =
      op === "open"
        ? "Fenêtre ouverte pour tous les jetons admissibles."
        : "Puce ≈ " +
          temp(d.temp) +
          " · " +
          d.count +
          (d.count > 1 ? " mesures en mémoire" : " mesure en mémoire") +
          (d.count ? " · Dernière enregistrée " + temp(d.last) : "");
  text("#detail", detail);
  await refreshActivity();
  return d;
}
for (const b of all("[data-op]")) b.onclick = run(() => board(b.dataset.op));
$("#compare").onclick = run(async () => {
  text("#comparison", "Lecture des deux stations…");
  try {
    const { results } = await request("compare", { token: current.share });
    text("#comparison", results.map((r) =>
      r.station + suiteLabel(r.alg) + " · " + (names[r.status] || "Erreur") + " · " +
      (r.us / 1000).toFixed(1) + " ms · " + r.heap + " o de tas libre · " +
      r.stack + " o de pile libre min."
    ).join("   /   "));
    await refreshActivity();
  } catch (error) {
    text("#comparison", "Comparaison interrompue. Une lecture a pu avoir lieu.");
    throw error;
  }
});
for (const op of ["info", "revoke", "clear", "loop"])
  $("#" + op).onclick = run(() => board(op));
$("#leave").onclick = () => {
  tour = null;
  $("#guide").hidden = true;
};
function guide() {
  const { steps, index } = tour;
  const [node, op, , explain] = steps[index];
  text(
    "#step",
    "Étape " + (index + 1) + " / " + steps.length + " · " + node.name,
  );
  text("#instruction", explain);
  text("#next", ops[op] + " · " + node.name + " →");
  $("#guide").hidden = false;
}
$("#tour").onclick = run(async () => {
  $("#guide").hidden = true;
  // Six tour nodes plus the optional independent phone grant.
  if (nodes.length + 7 > 64)
    throw Error("Recharge la page après avoir exporté les jetons à garder.");
  const info = await board("info");
  if (info.entries >= 16 || info.fault)
    throw Error("Vérifie le stockage de la carte avant le parcours.");
  const root = await issue(["read", "record", "open"]);
  const team = await append(root, "team");
  const reader = await append(team, "reader");
  const visitor = await append(reader, "window");
  const sibling = await append(root, "saved");
  const remote = await append(root, info.station === "A" ? "B" : "A");
  tour = {
    index: 0,
    steps: [
      [
        root,
        "read",
        "allow",
        "Lis la température interne de la puce avec les droits de départ.",
      ],
      [
        team,
        "record",
        "allow",
        "L’équipe peut lire et enregistrer. Sauvegarde une mesure en mémoire.",
      ],
      [
        reader,
        "record",
        "deny",
        "Le lecteur a reçu un droit plus étroit. Sa tentative d’écriture doit échouer.",
      ],
      [
        reader,
        "read",
        "allow",
        "Relis le compteur. Le refus précédent ne doit pas l’avoir changé.",
      ],
      [
        remote,
        "read",
        "deny",
        "Ce jeton ne fonctionne que sur l’autre station.",
      ],
      [
        root,
        "open",
        "allow",
        "Ouvre une fenêtre de 30 secondes pour le visiteur.",
      ],
      [
        visitor,
        "read",
        "allow",
        "Utilise le jeton limité à la lecture pendant cette fenêtre.",
      ],
      [
        team,
        "revoke",
        "stored",
        "Révoque la branche Équipe par USB. Cette décision survit au redémarrage.",
      ],
      [
        reader,
        "read",
        "revoked",
        "Le lecteur descend de l’équipe. Sa lecture doit être bloquée.",
      ],
      [
        sibling,
        "read",
        "allow",
        "Cette branche indépendante exige un échantillon enregistré. Elle reste valide.",
      ],
    ],
  };
  select(root);
  $("#reader").hidden = true;
  $("#next").hidden = false;
  guide();
});
$("#next").onclick = run(async () => {
  const [node, op, expected] = tour.steps[tour.index];
  select(node);
  const d = await board(op, node);
  if (!d) return;
  if (tour.index === 6 && d.status === "deny" && !d.window) {
    tour.index--;
    guide();
    return;
  }
  if (
    d.status !== expected &&
    !(expected === "stored" && d.status === "duplicate")
  )
    throw Error(
      "Résultat différent du scénario. Vérifie la décision et l’état de la carte.",
    );
  if (++tour.index === tour.steps.length) {
    text("#step", "Parcours terminé");
    text(
      "#instruction",
      "La branche Équipe reste révoquée. Pour le téléphone, crée un nouveau jeton limité à la lecture. Il fonctionnera aussi après redémarrage.",
    );
    $("#next").hidden = true;
    $("#reader").hidden = false;
  } else guide();
});

function renderActivity() {
  if (!snapshot) return;
  const { events, received } = snapshot;
  const visible = events.filter(
    (e) => !$("#remote").checked || e.via === "HTTP",
  );
  const log = $("#history");
  const latest = events.find((e) => e.via === "HTTP");
  $("#latest").hidden = !latest || Boolean(snapshot.stale);
  if (latest)
    text(
      "#latest",
      "Dernier accès HTTP · " +
        new Date(received - latest.age).toLocaleTimeString("fr-FR") +
        " · " +
        ops[latest.op] +
        " · " +
        names[latest.status] + suiteLabel(latest.alg) +
        (latest.ref ? " · " + latest.ref.slice(0, 8) : "") +
        " ↘",
    );
  const expanded = new Set(
    [...log.querySelectorAll("details[open]")].map((e) => e.dataset.item),
  );
  log.replaceChildren();
  if (!visible.length)
    log.append(
      create(
        "p",
        $("#remote").checked
          ? "Aucune requête HTTP récente."
          : "Aucune décision depuis le démarrage.",
      ),
    );
  for (const e of visible) {
    const row = create("details", "");
    const local = nodes.filter((n) => e.ref && n.algorithm === e.alg && reference(n) === e.ref);
    const unique = new Set(local.map(last)).size === 1;
    const label = unique
      ? local[0].name
      : e.ref
        ? "Autre jeton"
        : e.op === "clear"
          ? "Administration"
          : "Non vérifié";
    const when = new Date(received - e.age).toLocaleTimeString("fr-FR");
    row.dataset.item = [when, e.via, e.ref, e.op, e.us].join("/");
    row.open = expanded.has(row.dataset.item);
    const title = create("summary", "");
    title.append(
      create("span", when + " · " + e.via),
      create(
        "strong",
        ops[e.op] +
          " · " +
          (names[e.status] || "Erreur") +
          (e.temp === null ? "" : " · ≈ " + temp(e.temp)),
      ),
      create("span", label + suiteLabel(e.alg) + (e.ref ? " · " + e.ref.slice(0, 8) : "")),
    );
    row.className =
      e.status === "allow"
        ? "success"
        : [
              "revoked",
              "deny",
              "invalid",
              "error",
              "sensor",
              "storage",
              "full",
            ].includes(e.status)
          ? "failure"
          : "";
    row.append(
      title,
      create(
        "p",
        (e.ref ? "Bloc " + e.ref + " · " : "") +
          (e.us
            ? (e.us / 1000).toFixed(1) + " ms · Mémoire de travail " + e.peak + " o · "
            : "") +
          "Pile libre min. " +
          e.stack +
          " o",
      ),
    );
    log.append(row);
  }
}
$("#remote").onchange = renderActivity;
async function refreshActivity() {
  try {
    const d = await request("activity");
    if (!Array.isArray(d.events)) throw Error();
    connection(d, false);
    snapshot = { events: d.events, received: Date.now() };
    renderActivity();
    text(
      "#sync",
      "USB et HTTP · " +
        d.events.length +
        " / 20 décisions · " +
        new Date().toLocaleTimeString("fr-FR"),
    );
  } catch {
    staleActivity();
  }
}
function staleActivity() {
  if (snapshot) snapshot.stale = true;
  $("#latest").hidden = true;
  text(
    "#sync",
    "Journal indisponible. Les lignes précédentes peuvent être anciennes.",
  );
}
// Do not race a user action for the only serial port. A failed operation
// is never submitted again by polling.
setInterval(() => {
  if (!busy && !pending && connected && !document.hidden)
    pending = refreshActivity().finally(() => {
      pending = null;
    });
}, 2500);
controls();
$("#info").click();
