// Shared UI helpers: custom cursor, decode-typing effect, intro gate, dive transition.
(function () {
  "use strict";
  const Q = {};

  Q.cursor = function () {
    if (!window.matchMedia("(pointer: fine)").matches) return;
    document.body.classList.add("qc");
    const ring = document.createElement("div"); ring.className = "cur-ring"; ring.setAttribute("aria-hidden", "true");
    const dot = document.createElement("div"); dot.className = "cur-dot"; dot.setAttribute("aria-hidden", "true");
    document.body.append(ring, dot);
    window.addEventListener("mousemove", (e) => {
      const t = "translate(" + e.clientX + "px," + e.clientY + "px)";
      ring.style.transform = t; dot.style.transform = t;
    }, { passive: true });
  };

  const JUNK = "█▓▒░#@$%&01<>/";
  // Types `text` into `el` with a short scramble tail before every new character.
  Q.decode = function (el, text, speed) {
    return new Promise((resolve) => {
      let n = 0, tick = 0;
      el.textContent = "";
      const main = document.createTextNode("");
      const tail = document.createElement("span"); tail.className = "accent";
      el.append(main, tail);
      const iv = setInterval(() => {
        tick++; n++;
        main.nodeValue = text.slice(0, n);
        let t = "";
        for (let i = 0; i < Math.min(3, text.length - n); i++) t += JUNK[(tick * 7 + i * 5 + n) % JUNK.length];
        tail.textContent = t;
        if (n >= text.length) { clearInterval(iv); tail.remove(); resolve(); }
      }, speed || 34);
    });
  };

  // Intro gate: boot screen with cycling glyphs → panel slides up → "Войти".
  Q.gate = function (gate, onEnter) {
    if (!gate) { onEnter(); return; }
    if (sessionStorageSafe("qorgan.entered")) { gate.remove(); onEnter(true); return; }
    const glyph = gate.querySelector(".gate-glyph");
    const pct = gate.querySelector("[data-boot]");
    const word = "QORGAN";
    let g = 0, boot = 0;
    const iv = setInterval(() => {
      g++; boot = Math.min(100, boot + 4);
      glyph.textContent = word[g % word.length];
      pct.textContent = String(boot).padStart(3, "0");
      if (boot >= 100) { clearInterval(iv); gate.classList.add("ready"); gate.querySelector("[data-enter]").focus(); }
    }, 90);
    const enter = () => {
      if (!gate.classList.contains("ready")) return;
      gate.classList.add("open");
      setSessionSafe("qorgan.entered");
      setTimeout(() => gate.remove(), 1400);
      onEnter(false);
    };
    gate.querySelector("[data-enter]").addEventListener("click", enter);
    const skip = gate.querySelector("[data-skip]");
    if (skip) skip.addEventListener("click", () => { gate.classList.add("ready"); clearInterval(iv); enter(); });
  };

  function sessionStorageSafe(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }
  function setSessionSafe(k) { try { sessionStorage.setItem(k, "1"); } catch (e) { /* private mode */ } }

  // Dive: camera goes under water, UI dissolves, title rises, then navigate.
  Q.dive = function (scene, href) {
    const page = document.querySelector(".page");
    const title = document.querySelector(".dive-title");
    if (scene && scene.ok) scene.dive(true);
    if (page) page.classList.add("hide");
    const depth = title && title.querySelector("[data-depth]");
    setTimeout(() => {
      if (title) title.classList.add("on");
      let d = 0;
      const iv = setInterval(() => { d += 2; if (depth) depth.textContent = d; }, 40);
      setTimeout(() => { clearInterval(iv); window.location.href = href; }, 1800);
    }, (scene && scene.ok) ? 1700 : 300);
  };

  window.Q = Q;
})();
