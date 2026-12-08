// Language switch (ru / kk). Static texts exist twice in the HTML (data-l="ru" / data-l="kk")
// and CSS shows one set; dynamic texts come from the dictionary below.
(function () {
  "use strict";
  const D = {
    ru: {
      status_ready: "> карантин готов", status_running: "> вскрытие идёт", status_done: "> досье готово",
      ai_claude: "ИИ: Claude", ai_offline: "ИИ: офлайн-режим", api_down: "API недоступен",
      server_down: "Сервер недоступен. Проверьте, что Qorgan запущен.", upload_err: "Ошибка загрузки: ",
      meta_no_run: " КБ · запуск не выполняется", scan_failed: "Разбор не удался: ", unknown_err: "неизвестная ошибка",
      evidence_n: "улик: ", t_test: "Тестовая угроза", t_susp: "Осторожно", t_clean: "Угроз не найдено", t_incomplete: "Не проверено",
      dont_open: "Не открывай", risk_aria: "Риск {0} из 100", prov_offline: "офлайн-режим", chat_offline: "офлайн",
      no_expl: "Объяснение недоступно.", show_ev: "Показать улику ", pcs: " шт.",
      p_name: "Имя", p_type: "Тип", p_size: "Размер", p_bytes: " байт", p_entropy: "Энтропия", p_scan: "Разбор",
      p_ms: " мс · движок ", p_signed: " · подписан", p_unsigned: " · без подписи", p_imports: " · импортов ",
      q_clean: ["Можно ли открывать?", "Что ты проверил?", "Есть ли сетевые адреса?"],
      q_incomplete: ["Почему не удалось проверить?", "Можно ли открывать?", "Что мне сделать?"],
      risk_unknown: "RISK [??????????] содержимое не проверено",
      q_bad: ["Что он крадёт?", "Куда отправляет данные?", "Он останется в системе?", "Я уже открыл — что делать?"],
      asking: "qorgan.ai> допрашиваю…", no_answer: "Нет ответа.", evidence_ref: "↳ улики: ",
      deleted: "Отчёт удалён с сервера.",
      "Пустой файл": "Пустой файл", "Пример не найден": "Пример не найден", "Слишком много проверок, подождите минуту": "Слишком много проверок, подождите минуту",
    },
    kk: {
      status_ready: "> карантин дайын", status_running: "> талдау жүріп жатыр", status_done: "> досье дайын",
      ai_claude: "ЖИ: Claude", ai_offline: "ЖИ: офлайн режим", api_down: "API қолжетімсіз",
      server_down: "Сервер қолжетімсіз. Qorgan іске қосылғанын тексеріңіз.", upload_err: "Жүктеу қатесі: ",
      meta_no_run: " КБ · іске қосылмайды", scan_failed: "Талдау сәтсіз аяқталды: ", unknown_err: "белгісіз қате",
      evidence_n: "дәлелдер: ", t_test: "Сынақ қаупі", t_susp: "Абай болыңыз", t_clean: "Қауіп табылмады", t_incomplete: "Тексерілмеді",
      dont_open: "Ашпа", risk_aria: "Тәуекел 100-ден {0}", prov_offline: "офлайн режим", chat_offline: "офлайн",
      no_expl: "Түсіндірме қолжетімсіз.", show_ev: "Дәлелді көрсету ", pcs: " дана",
      p_name: "Атауы", p_type: "Түрі", p_size: "Өлшемі", p_bytes: " байт", p_entropy: "Энтропия", p_scan: "Талдау",
      p_ms: " мс · қозғалтқыш ", p_signed: " · қолтаңбасы бар", p_unsigned: " · қолтаңбасыз", p_imports: " · импорттар ",
      q_clean: ["Ашуға бола ма?", "Нені тексердің?", "Желілік мекенжайлар бар ма?"],
      q_incomplete: ["Неге тексеру мүмкін болмады?", "Ашуға бола ма?", "Не істеуім керек?"],
      risk_unknown: "RISK [??????????] мазмұны тексерілмеді",
      q_bad: ["Ол не ұрлайды?", "Деректерді қайда жібереді?", "Жүйеде қала ма?", "Мен ашып қойдым — не істеу керек?"],
      asking: "qorgan.ai> тергеп жатырмын…", no_answer: "Жауап жоқ.", evidence_ref: "↳ дәлелдер: ",
      deleted: "Есеп серверден жойылды.",
      "Пустой файл": "Бос файл", "Пример не найден": "Мысал табылмады", "Слишком много проверок, подождите минуту": "Тексеру тым көп, бір минут күтіңіз",
    },
  };

  function stored() { try { return localStorage.getItem("qorgan.lang"); } catch (e) { return null; } }
  function store(v) { try { localStorage.setItem("qorgan.lang", v); } catch (e) { /* private mode */ } }

  const I = {
    lang: stored() === "kk" ? "kk" : "ru",
    t(key, a) {
      const v = (D[I.lang] && D[I.lang][key]) != null ? D[I.lang][key] : (D.ru[key] != null ? D.ru[key] : key);
      return typeof v === "string" && a != null ? v.replace("{0}", a) : v;
    },
    set(lang) {
      I.lang = lang === "kk" ? "kk" : "ru";
      store(I.lang);
      apply();
      window.dispatchEvent(new CustomEvent("qorgan:lang", { detail: I.lang }));
    },
  };

  function apply() {
    document.documentElement.lang = I.lang;
    document.querySelectorAll("[data-setlang]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-setlang") === I.lang));
    });
    document.querySelectorAll("[data-ph-" + I.lang + "]").forEach((n) => {
      n.setAttribute("placeholder", n.getAttribute("data-ph-" + I.lang));
    });
  }

  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("[data-setlang]");
    if (b) I.set(b.getAttribute("data-setlang"));
  });
  apply();
  document.addEventListener("DOMContentLoaded", apply);
  window.QI18N = I;
})();
