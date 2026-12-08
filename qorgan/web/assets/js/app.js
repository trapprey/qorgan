// Qorgan app: upload → live log over SSE → dossier → interrogation chat (ru / kk).
// Every string that comes from the analysed file is inserted with textContent, never as HTML.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const I = window.QI18N;
  const t = (k, a) => I.t(k, a);

  const params = new URLSearchParams(location.search);
  const fromDive = params.get("from") === "dive";
  const startExample = params.get("example");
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
  let health = null;
  let status = "status_ready";

  function setStatus(key) { status = key; $("status-line").textContent = t(key); }
  function renderHealth() {
    $("ai-mode").textContent = !health ? t("api_down") : health.ai === "claude" ? t("ai_claude") : t("ai_offline");
  }
  fetch("/api/health").then((r) => r.json()).then((h) => { health = h; renderHealth(); }).catch(() => renderHealth());
  setStatus("status_ready");

  function show(view) {
    ["v-upload", "v-analysis", "v-report"].forEach((v) => { $(v).hidden = v !== view; });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  const drop = $("drop"), input = $("file");
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) start(e.dataTransfer.files[0]); });
  input.addEventListener("change", () => { if (input.files[0]) start(input.files[0]); });
  document.querySelectorAll("[data-example]").forEach((b) => b.addEventListener("click", () => runExample(b.dataset.example)));

  async function runExample(id) {
    $("upload-err").textContent = "";
    const btns = document.querySelectorAll("[data-example]");
    btns.forEach((b) => { b.disabled = true; });
    let res;
    try {
      res = await fetch("/api/examples/" + encodeURIComponent(id) + "?lang=" + I.lang, { method: "POST" });
    } catch (e) {
      $("upload-err").textContent = t("server_down");
      btns.forEach((b) => { b.disabled = false; });
      return;
    }
    btns.forEach((b) => { b.disabled = false; });
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      $("upload-err").textContent = j.detail ? t(String(j.detail)) : (t("upload_err") + res.status);
      return;
    }
    const j = await res.json();
    analyse(j.scan_id, { name: j.name, size: j.size });
  }
  if (startExample) {
    if (!fromDive) history.replaceState(null, "", "/app");
    setTimeout(() => runExample(startExample), fromDive ? 1200 : 0);
  }

  async function start(file) {
    $("upload-err").textContent = "";
    const fd = new FormData();
    fd.append("file", file, file.name);
    let res;
    try {
      res = await fetch("/api/scans?lang=" + I.lang, { method: "POST", body: fd });
    } catch (e) {
      $("upload-err").textContent = t("server_down");
      return;
    }
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      $("upload-err").textContent = j.detail ? t(String(j.detail)) : (t("upload_err") + res.status);
      return;
    }
    const { scan_id } = await res.json();
    input.value = "";
    analyse(scan_id, file);
  }

  function analyse(id, file) {
    show("v-analysis");
    setStatus("status_running");
    $("a-name").textContent = file.name;
    $("a-meta").textContent = (file.size / 1024).toFixed(1) + t("meta_no_run");
    const log = $("a-log");
    log.textContent = "";
    let n = 0;
    const bar = $("a-bar");
    const tick = setInterval(() => {
      n = (n + 1) % 21;
      bar.textContent = "[" + "█".repeat(n) + "░".repeat(20 - n) + "]";
    }, 90);
    const es = new EventSource("/api/scans/" + id + "/events?lang=" + I.lang);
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
      const r = await fetchReport(id);
      setTimeout(() => { history_ = []; clearChat(); render(r); }, 700);
    });
    es.onerror = () => { es.close(); clearInterval(tick); pollUntilDone(id); };
  }

  function fetchReport(id) { return fetch("/api/scans/" + id + "?lang=" + I.lang).then((x) => x.json()); }

  async function pollUntilDone(id) {
    for (let i = 0; i < 120; i++) {
      const r = await fetchReport(id).catch(() => null);
      if (r && r.status !== "running") { history_ = []; clearChat(); render(r); return; }
      await new Promise((ok) => setTimeout(ok, 1000));
    }
  }

  const TITLE_FX = {
    ru: [["Н", ""], ["е", "fa"], ["\n", ""], ["о", ""], ["т", "fb"], ["к", ""], ["р", ""], ["ы", "fa"], ["в", ""], ["а", "fb"], ["й", "fa"]],
    kk: [["А", ""], ["ш", "fa"], ["п", "fb"], ["а", "fa"]],
  };

  function render(r) {
    if (r.status === "error") {
      show("v-upload");
      $("upload-err").textContent = t("scan_failed") + (r.error || t("unknown_err"));
      return;
    }
    current = r;
    show("v-report");
    setStatus("status_done");
    const v = r.verdict;
    $("r-verdict").className = "verdict v-" + v.level;

    const chips = $("r-chips"); chips.textContent = "";
    chips.append(el("span", "lvl", "■ " + v.label));
    if (v.family) chips.append(el("span", null, v.family));
    chips.append(el("span", null, r.file.type_label));
    chips.append(el("span", null, t("evidence_n") + r.evidence.length));

    const tt = $("r-title"); tt.textContent = "";
    const isTest = r.findings.some((f) => f.rule_id === "QRG-TST-001");
    if (v.level === "malicious" && !isTest) {
      tt.setAttribute("aria-label", t("dont_open"));
      TITLE_FX[I.lang].forEach(([ch, cls]) => {
        if (ch === "\n") { tt.append(el("br")); return; }
        const s = el("span", cls || null, ch); s.setAttribute("aria-hidden", "true"); tt.append(s);
      });
    } else {
      tt.removeAttribute("aria-label");
      tt.textContent = v.level === "malicious" ? t("t_test") : v.level === "suspicious" ? t("t_susp")
        : v.level === "incomplete" ? t("t_incomplete") : t("t_clean");
    }
    const unchecked = v.unchecked || [];
    $("r-unchecked").hidden = !unchecked.length || (v.level === "incomplete" && unchecked.length === 1);
    const ul = $("r-unchecked-list"); ul.textContent = "";
    unchecked.forEach((u) => ul.append(el("li", null, u)));
    $("r-headline").textContent = "> " + v.headline;
    const filled = Math.round(v.score / 10);
    const risk = $("r-risk");
    risk.textContent = v.level === "incomplete" ? t("risk_unknown")
      : "RISK [" + "█".repeat(filled) + "░".repeat(10 - filled) + "] " + v.score + "/100";
    risk.setAttribute("aria-label", t("risk_aria", v.score));

    const ai = r.ai || {};
    $("r-ai-prov").textContent = ai.provider === "claude" ? "claude · " + (ai.model || "") : t("prov_offline");
    $("chat-prov").textContent = ai.provider === "claude" ? "claude" : t("chat_offline");
    renderCited($("r-ai"), ai.text || t("no_expl"));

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

    const adv = $("r-advice"); adv.textContent = "";
    v.advice.forEach((a) => adv.append(el("li", null, a)));
    $("r-advice-box").hidden = !v.advice.length;
    const cav = $("r-caveats"); cav.textContent = "";
    v.caveats.forEach((c) => cav.append(el("li", null, c)));

    const tb = $("r-evidence"); tb.textContent = "";
    r.evidence.forEach((e) => {
      const tr = el("tr"); tr.id = "ev-" + e.id;
      tr.append(el("td", null, e.id), el("td", null, e.detail || e.kind), el("td", null, e.location), el("td", null, e.value));
      tb.append(tr);
    });
    $("r-ev-count").textContent = r.evidence.length + t("pcs");

    const pp = $("r-passport"); pp.textContent = "";
    const add = (k, val) => { pp.append(el("dt", null, k), el("dd", null, String(val))); };
    add(t("p_name"), r.file.name); add(t("p_type"), r.file.type_label); add(t("p_size"), r.file.size + t("p_bytes"));
    add("SHA-256", r.file.sha256); add("MD5", r.file.md5); add(t("p_entropy"), r.file.entropy);
    add(t("p_scan"), (r.duration_ms || 0) + t("p_ms") + r.engine_version);
    if (r.facts && r.facts.pe) {
      add("PE", (r.facts.pe.arch || "") + (r.facts.pe.signed ? t("p_signed") : t("p_unsigned")) + t("p_imports") + (r.facts.pe.imports || 0));
    }
    renderSuggestions();
  }

  function renderSuggestions() {
    if (!current) return;
    const sg = $("chat-sugg"); sg.textContent = "";
    const lv = current.verdict.level;
    const qs = lv === "clean" ? t("q_clean") : lv === "incomplete" ? t("q_incomplete") : t("q_bad");
    qs.forEach((q) => { const b = el("button", null, "> " + q); b.type = "button"; b.addEventListener("click", () => ask(q)); sg.append(b); });
  }

  function clearChat() {
    const log = $("chat-log");
    while (log.children.length > 1) log.lastChild.remove();
  }

  function citeBtn(id) {
    const b = el("button", "cite", id);
    b.type = "button";
    b.title = t("show_ev") + id;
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
    const wait = el("div", "msg ai wait", t("asking"));
    log.append(wait);
    log.scrollTop = log.scrollHeight;
    let res;
    try {
      res = await fetch("/api/scans/" + current.scan_id + "/chat", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: q, history: history_.slice(-8), lang: I.lang }),
      }).then((x) => x.json());
    } catch (err) {
      res = { text: t("server_down") };
    }
    wait.remove();
    const msg = el("div", "msg ai");
    msg.append(el("span", "who accent", "qorgan.ai> "));
    const body = el("span");
    renderCited(body, res.text || (res.detail ? t(String(res.detail)) : t("no_answer")));
    msg.append(body);
    if (res.citations && res.citations.length) msg.append(el("span", "src", t("evidence_ref") + res.citations.join(", ")));
    log.append(msg);
    log.scrollTop = log.scrollHeight;
    history_.push({ role: "user", content: q }, { role: "assistant", content: res.text || "" });
  }

  window.addEventListener("qorgan:lang", async () => {
    setStatus(status);
    renderHealth();
    if (current && !$("v-report").hidden) {
      const r = await fetchReport(current.scan_id).catch(() => null);
      if (r && r.verdict) render(r);
    }
  });

  $("btn-new").addEventListener("click", () => { current = null; show("v-upload"); setStatus("status_ready"); });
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
    setStatus("status_ready");
    $("upload-err").textContent = t("deleted");
  });

  void scene;
})();
