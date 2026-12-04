// The filter keeps the terms whose name or text holds what is typed; a section left with
// none is hidden with them.
(() => {
  const input = document.getElementById("glossary-filter");
  const none = document.getElementById("glossary-none");
  input.addEventListener("input", () => {
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    for (const section of document.querySelectorAll(".glossary-section")) {
      let any = false;
      for (const term of section.querySelectorAll(".glossary-term")) {
        const hit = !q || term.textContent.toLowerCase().includes(q);
        term.hidden = !hit;
        any ||= hit;
        shown += hit;
      }
      section.hidden = !any;
    }
    none.hidden = shown > 0;
  });
})();
