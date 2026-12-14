// The examples call the address the browser reached, which the server can only guess at
// behind a proxy, and each one has a button that copies it.  How an agent connects is
// connect.js's, which does the same for its own commands.
(() => {
  const own = (node) => !node.closest(".mcp-connect");
  for (const span of document.querySelectorAll(".docs .origin")) {
    if (own(span)) span.textContent = location.origin;
  }
  for (const block of document.querySelectorAll(".docs .code")) {
    if (own(block)) copyable(block);
  }
})();
