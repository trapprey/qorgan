// Landing: gate → typed headline → story sections → dive into the app.
(function () {
  "use strict";
  const scene = new window.QorganScene(document.getElementById("scene"));
  const I = window.QI18N;
  window.Q.cursor();

  const fillAll = () => {
    document.querySelectorAll("[data-type]").forEach((el) => { el.textContent = el.getAttribute("data-type"); });
  };
  let typed = false;

  const typeHero = async () => {
    const h1 = document.querySelector('.hero-h[data-l="' + I.lang + '"]');
    document.querySelectorAll('.hero-h:not([data-l="' + I.lang + '"]) [data-type]').forEach((el) => {
      el.textContent = el.getAttribute("data-type");
    });
    for (const el of h1.querySelectorAll("[data-type]")) {
      if (typed) break;
      await window.Q.decode(el, el.getAttribute("data-type"), 38);
    }
    typed = true;
    fillAll();
    document.querySelectorAll(".after").forEach((el) => el.classList.add("on"));
  };

  window.addEventListener("qorgan:lang", () => { if (typed) fillAll(); });

  window.Q.gate(document.getElementById("gate"), (skipped) => {
    setTimeout(typeHero, skipped ? 0 : 900);
  });

  document.querySelectorAll("[data-dive]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      const href = a.getAttribute("href");
      window.Q.dive(scene, href + (href.includes("?") ? "&" : "?") + "from=dive");
    });
  });
})();
