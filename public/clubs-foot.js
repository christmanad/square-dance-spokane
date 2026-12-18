/* Keeps the "Club websites" list in the footer up to date with the club list kept by the Council.
   The links already in the page are used if this cannot load. */
(function () {
  var ul = document.getElementById("footClubs");
  if (!ul || !window.fetch) return;
  fetch("/api/clubs").then(function (r) { return r.ok ? r.json() : []; }).then(function (list) {
    var items = (list || []).filter(function (c) { return c.site; });
    if (!items.length) return;
    items.sort(function (a, b) { return String(a.name).replace(/^the\s+/i, "").localeCompare(String(b.name).replace(/^the\s+/i, ""), "en", { sensitivity: "base" }); });
    ul.textContent = "";
    items.forEach(function (c) {
      var li = document.createElement("li"), a = document.createElement("a"), sr = document.createElement("span");
      a.href = c.site; a.target = "_blank"; a.rel = "noopener"; a.appendChild(document.createTextNode(c.name));
      sr.className = "sr"; sr.textContent = " (opens in a new tab)"; a.appendChild(sr);
      li.appendChild(a); ul.appendChild(li);
    });
  }).catch(function () {});
})();
