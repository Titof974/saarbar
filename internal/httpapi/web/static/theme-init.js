// The theme is set on the root before anything paints, so a load does not show the other
// theme first: the stored choice, else the browser's own preference.  So is a sidebar the
// reader narrowed to its icons, so a load does not show it wide first.  This one script
// blocks the page, in the head, for that reason.  storedTheme is read by the layout's theme
// select.
let storedTheme = null;
try { storedTheme = localStorage.getItem("theme"); } catch {}
document.documentElement.dataset.theme = storedTheme
  || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
try {
  if (localStorage.getItem("sidebar") === "collapsed") document.documentElement.dataset.sidebar = "collapsed";
} catch {}
