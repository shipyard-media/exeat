(function () {
  var lines = [
    "$ exeat init",
    "wrote ~/.exeat/policies/claude.yaml",
    "wrote ~/.exeat/secrets.env",
    "$ exeat doctor",
    "ok    docker         Docker Desktop",
    "ok    daemon         net mode proxy-container",
    "$ exeat run claude",
    "example.com  deny",
    "api.anthropic.com  allow  secret injected",
    "git push  waiting",
    "$ exeat inbox",
    "  [1] ap_1  git push  github.com",
    "[a]pprove first  [d]eny first  [q]uit > a",
    "approved"
  ];
  var term = document.getElementById("term");
  if (!term) return;
  var index = 0;
  var shown = "";

  function tick() {
    if (index >= lines.length) {
      index = 0;
      shown = "";
      window.setTimeout(tick, 900);
      return;
    }
    shown += (shown ? "\n" : "") + lines[index];
    index += 1;
    term.textContent = shown + " ";
    var cursor = document.createElement("span");
    cursor.className = "cursor";
    cursor.textContent = " ";
    term.appendChild(cursor);
    window.setTimeout(tick, index === lines.length ? 1600 : 700);
  }

  tick();
})();
