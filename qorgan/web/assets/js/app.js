// Qorgan app: upload → live log over SSE → dossier → interrogation chat.
// Every string that comes from the analysed file is inserted with textContent, never as HTML.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

  const fromDive = new URLSearchParams(location.search).get("from") === "dive";
  const scene = new window.QorganScene($("scene"), { under: true });
  window.Q.cursor();

  // arrival: same title as the landing dive, then the interface surfaces
  const page = $("page");
  const title = document.querySelector(".dive-title");
  if (fromDive) {
    page.classList.add("arrive");
    title.classList.add("on");
    history.replaceState(null, "", "/app");
    setTimeout(() => { title.classList.remove("on"); title.classList.add("off"); page.classList.remove("arrive"); }, 1100);
  }

  let current = null;
  let history_ = [];

  fetch("/api/health").then((r) => r.json()).then((h) => {
    $("ai-mode").textContent = h.ai === "claude" ? "ИИ: Claude" : "ИИ: офлайн-режим";
  }).catch(() => { $("ai-mode").textContent = "API недоступен"; });

  function show(view) {
    ["v-upload", "v-analysis", "v-report"].forEach((v) => { $(v).hidden = v !== view; });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // ---------------------------------------------------------------- upload
  const drop = $("drop"), input = $("file");
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) start(e.dataTransfer.files[0]); });
  input.addEventListener("change", () => { if (input.files[0]) start(input.files[0]); });

  async function start(file) {
    $("upload-err").textContent = "";
    const fd = new FormData();
    fd.append("file", file, file.name);
    let res;
    try {
      res = await fetch("/api/scans", { method: "POST", body: fd });
    } catch (e) {
      $("upload-err").textContent = "Сервер недоступен. Проверьте, что Qorgan запущен.";
      return;
    }
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      $("upload-err").textContent = j.detail || ("Ошибка загрузки: " + res.status);
      return;
    }
    const { scan_id } = await res.json();
    input.value = "";
    analyse(scan_id, file);
  }

  // -------------------------------------------------------------- analysis
  function analyse(id, file) {
    show("v-analysis");
    $("status-line").textContent = "> вскрытие идёт";
    $("a-name").textContent = file.name;
    $("a-meta").textContent = (file.size / 1024).toFixed(1) + " КБ · запуск не выполняется";
    const log = $("a-log");
    log.textContent = "";
    let n = 0;
    const bar = $("a-bar");
    const tick = setInterval(() => {
      n = (n + 1) % 21;
      bar.textContent = "[" + "█".repeat(n) + "░".repeat(20 - n) + "]";
    }, 90);
    const es = new EventSource("/api/scans/" + id + "/events");
    es.addEventListener("log", (e) => {
      const l = JSON.parse(e.data);
      const li = el("li", l.level);
      li.append(el("span", "t", "[" + l.t.toFixed(2) + "s]"), el("span", "s", l.source), el("span", "m", l.message));
      log.append(li);
      log.scrollTop = log.scrollHeight;
    });
    es.addEventListener("done", async () => {
      es.close();
      clearInterval(tick);
      bar.textContent = "[" + "█".repeat(20) + "]";
      const r = await fetch("/api/scans/" + id).then((x) => x.json());
      setTimeout(() => render(r), 700);
    });
    es.onerror = () => { es.close(); clearInterval(tick); pollUntilDone(id); };
  }

  async function pollUntilDone(id) {
    for (let i = 0; i < 120; i++) {
      const r = await fetch("/api/scans/" + id).then((x) => x.json()).catch(() => null);
      if (r && r.status !== "running") { render(r); return; }
      await new Promise((ok) => setTimeout(ok, 1000));
    }
  }

  // ---------------------------------------------------------------- report
  const TITLES = {
    malicious: [["Н", ""], ["е", "fa"], ["\n", ""], ["о", ""], ["т", "fb"], ["к", ""], ["р", ""], ["ы", "fa"], ["в", ""], ["а", "fb"], ["й", "fa"]],
  };

  function render(r) {
    if (r.status === "error") {
      show("v-upload");
      $("upload-err").textContent = "Разбор не удался: " + (r.error || "неизвестная ошибка");
      return;
    }
    current = r;
    history_ = [];
    show("v-report");
    $("status-line").textContent = "> досье готово";
    const v = r.verdict;
    const box = $("r-verdict");
    box.className = "verdict v-" + v.level;

    const chips = $("r-chips"); chips.textContent = "";
    chips.append(el("span", "lvl", "■ " + v.label));
    if (v.family) chips.append(el("span", null, v.family));
    chips.append(el("span", null, r.file.type_label));
    chips.append(el("span", null, "улик: " + r.evidence.length));

    const t = $("r-title"); t.textContent = "";
    if (v.level === "malicious" && !(v.family || "").startsWith("Тестовый")) {
      t.setAttribute("aria-label", "Не открывай");
      TITLES.malicious.forEach(([ch, cls]) => {
        if (ch === "\n") { t.append(el("br")); return; }
        const s = el("span", cls || null, ch); s.setAttribute("aria-hidden", "true"); t.append(s);
      });
    } else {
      t.removeAttribute("aria-label");
      t.textContent = v.level === "malicious" ? "Тестовая угроза" : v.level === "suspicious" ? "Осторожно" : "Угроз не найдено";
    }
    $("r-headline").textContent = "> " + v.headline;
    const filled = Math.round(v.score / 10);
    const risk = $("r-risk");
    risk.textContent = "RISK [" + "█".repeat(filled) + "░".repeat(10 - filled) + "] " + v.score + "/100";
    risk.setAttribute("aria-label", "Риск " + v.score + " из 100");

    // AI explanation
    const ai = r.ai || {};
    $("r-ai-prov").textContent = ai.provider === "claude" ? "claude · " + (ai.model || "") : "офлайн-режим";
    $("chat-prov").textContent = ai.provider === "claude" ? "claude" : "офлайн";
    renderCited($("r-ai"), ai.text || "Объяснение недоступно.");

    // findings
    const fl = $("r-findings"); fl.textContent = "";
    const evById = {};
    r.evidence.forEach((e) => { evById[e.id] = e; });
    $("r-nofind").hidden = r.findings.length > 0;
    r.findings.forEach((f) => {
      const li = el("li");
      const top = el("div", "f-top");
      top.append(el("span", "f-sev sev-" + f.severity, f.severity), el("span", "f-title", f.title));
      const meta = el("div", "f-meta");
      meta.append(el("span", "att", f.rule_id));
      f.techniques.forEach((tq) => meta.append(el("span", "att", tq.id + " " + tq.name)));
      const evl = el("ul", "f-ev");
      f.evidence_ids.slice(0, 6).forEach((id) => {
        const e = evById[id]; if (!e) return;
        const row = el("li");
        row.append(citeBtn(id), document.createTextNode(" " + e.location + " → "), el("b", null, e.value));
        evl.append(row);
      });
      li.append(top, el("p", "f-exp", f.explanation), meta, evl);
      fl.append(li);
    });

    // advice + caveats
    const adv = $("r-advice"); adv.textContent = "";
    v.advice.forEach((a) => adv.append(el("li", null, a)));
    $("r-advice-box").hidden = !v.advice.length;
    const cav = $("r-caveats"); cav.textContent = "";
    v.caveats.forEach((c) => cav.append(el("li", null, c)));

    // evidence table
    const tb = $("r-evidence"); tb.textContent = "";
    r.evidence.forEach((e) => {
      const tr = el("tr"); tr.id = "ev-" + e.id;
      tr.append(el("td", null, e.id), el("td", null, e.detail || e.kind), el("td", null, e.location), el("td", null, e.value));
      tb.append(tr);
    });
    $("r-ev-count").textContent = r.evidence.length + " шт.";

    // passport
    const pp = $("r-passport"); pp.textContent = "";
    const add = (k, val) => { pp.append(el("dt", null, k), el("dd", null, String(val))); };
    add("Имя", r.file.name); add("Тип", r.file.type_label); add("Размер", r.file.size + " байт");
    add("SHA-256", r.file.sha256); add("MD5", r.file.md5); add("Энтропия", r.file.entropy);
    add("Разбор", (r.duration_ms || 0) + " мс · движок " + r.engine_version);
    if (r.facts && r.facts.pe) add("PE", (r.facts.pe.arch || "") + (r.facts.pe.signed ? " · подписан" : " · без подписи") + " · импортов " + (r.facts.pe.imports || 0));

    // suggested questions
    const sg = $("chat-sugg"); sg.textContent = "";
    const qs = v.level === "clean"
      ? ["Можно ли открывать?", "Что ты проверил?", "Есть ли сетевые адреса?"]
      : ["Что он крадёт?", "Куда отправляет данные?", "Он останется в системе?", "Я уже открыл — что делать?"];
    qs.forEach((q) => { const b = el("button", null, "> " + q); b.type = "button"; b.addEventListener("click", () => ask(q)); sg.append(b); });
    const log = $("chat-log");
    while (log.children.length > 1) log.lastChild.remove();
  }

  function citeBtn(id) {
    const b = el("button", "cite", id);
    b.type = "button";
    b.title = "Показать улику " + id;
    b.addEventListener("click", () => highlight(id));
    return b;
  }

  function renderCited(node, text) {
    node.textContent = "";
    const parts = String(text).split(/\[(E\d+)\]/);
    parts.forEach((p, i) => { if (i % 2) node.append(citeBtn(p)); else if (p) node.append(document.createTextNode(p)); });
  }

  function highlight(id) {
    const row = $("ev-" + id);
    if (!row) return;
    document.querySelectorAll("tr.hl").forEach((x) => x.classList.remove("hl"));
    row.classList.add("hl");
    row.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  // ------------------------------------------------------------------ chat
  $("chat-f").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = $("chat-q").value.trim();
    if (q) ask(q);
  });

  async function ask(q) {
    if (!current) return;
    $("chat-q").value = "";
    const log = $("chat-log");
    const me = el("div", "msg me");
    me.append(el("span", "who", "you> "), document.createTextNode(q));
    log.append(me);
    const wait = el("div", "msg ai wait", "qorgan.ai> допрашиваю…");
    log.append(wait);
    log.scrollTop = log.scrollHeight;
    let res;
    try {
      res = await fetch("/api/scans/" + current.scan_id + "/chat", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: q, history: history_.slice(-8) }),
      }).then((x) => x.json());
    } catch (err) {
      res = { text: "Сервер недоступен." };
    }
    wait.remove();
    const msg = el("div", "msg ai");
    msg.append(el("span", "who accent", "qorgan.ai> "));
    const body = el("span");
    renderCited(body, res.text || res.detail || "Нет ответа.");
    msg.append(body);
    if (res.citations && res.citations.length) msg.append(el("span", "src", "↳ улики: " + res.citations.join(", ")));
    log.append(msg);
    log.scrollTop = log.scrollHeight;
    history_.push({ role: "user", content: q }, { role: "assistant", content: res.text || "" });
  }

  // --------------------------------------------------------------- actions
  $("btn-new").addEventListener("click", () => { current = null; show("v-upload"); $("status-line").textContent = "> карантин готов"; });
  $("btn-json").addEventListener("click", () => {
    if (!current) return;
    const blob = new Blob([JSON.stringify(current, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "qorgan-" + current.scan_id + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $("btn-del").addEventListener("click", async () => {
    if (!current) return;
    await fetch("/api/scans/" + current.scan_id, { method: "DELETE" });
    current = null;
    show("v-upload");
    $("upload-err").textContent = "Отчёт удалён с сервера.";
  });

  void scene;
})();
