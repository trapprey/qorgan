// Landing: gate → typed headline → story sections → dive into the app.
(function () {
  "use strict";
  const scene = new window.QorganScene(document.getElementById("scene"));
  window.Q.cursor();

  const typeHero = async () => {
    for (const el of document.querySelectorAll("[data-type]")) {
      await window.Q.decode(el, el.getAttribute("data-type"), 38);
    }
    document.querySelectorAll(".after").forEach((el) => el.classList.add("on"));
  };

  window.Q.gate(document.getElementById("gate"), (skipped) => {
    setTimeout(typeHero, skipped ? 0 : 900);
  });

  document.querySelectorAll("[data-dive]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      window.Q.dive(scene, a.getAttribute("href") + "?from=dive");
    });
  });
})();
