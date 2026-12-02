// Typesets every $…$ (inline) and $$…$$ (display) in the page with KaTeX's
// auto-render extension. Loaded with `defer` after katex.min.js and
// auto-render.min.js, so both are available when this runs.
//
// Pages that add math later (the demo log) call window.typeset(element).

const katexOptions = {
  delimiters: [
    { left: "$$", right: "$$", display: true },
    { left: "$", right: "$", display: false },
  ],
  throwOnError: false,
};

window.typeset = (element) => renderMathInElement(element, katexOptions);
window.typeset(document.body);
