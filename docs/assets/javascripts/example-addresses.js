/* Example tunnel addresses on the guide pages. The pages are written with the example network 10.0.0.0/24, which many home routers use, so a reader
   who copied it as it is would get a tunnel that clashes with their own network. Each visit shows a random uncommon network instead, picked by the same
   rule as on the setup page, and the same on every page until the tab is closed. A note under each command says that it is not the reader's IP.
   Nothing is sent anywhere: the network is kept in this tab's session storage only. Without JavaScript the pages show the written example. */
(function () {
  "use strict";

  var KEY = "secure-vps-example-net";
  var NOTE = "This is NOT your IP. It's a random example address.";
  /* The written example's prefix, when it starts an address: not inside a longer number, followed by the last part, and not a wider network such as
     the whole private range (a /8 or /16 is about all of 10.x.x.x, not about the tunnel). */
  var WRITTEN = /(^|[^0-9.])10\.0\.0\.(?=[0-9])(?!0\/(?:[0-9]|1[0-9]|2[0-3])(?![0-9]))/g;
  var PREFIX_LEN = 7;

  /* The same rule as the setup page: the second number from 64, because home routers and VPN apps mostly use 10.0 to 10.63. */
  function valid(prefix) {
    var m = /^10\.(\d{1,3})\.(\d{1,3})\.$/.exec(prefix || "");
    return !!m && +m[1] >= 64 && +m[1] <= 250 && +m[2] >= 1 && +m[2] <= 254;
  }

  function pick() {
    var kept = null;
    try { kept = window.sessionStorage.getItem(KEY); } catch (e) { kept = null; }
    if (valid(kept)) return kept;
    var r = new Uint32Array(2);
    window.crypto.getRandomValues(r);
    var prefix = "10." + (64 + r[0] % 187) + "." + (1 + r[1] % 254) + ".";
    try { window.sessionStorage.setItem(KEY, prefix); } catch (e) { /* storage is off: each page picks its own */ }
    return prefix;
  }

  function cls(el) { return " " + ((el.getAttribute && el.getAttribute("class")) || "") + " "; }

  function find(el, test, out) {
    for (var i = 0; i < el.childNodes.length; i++) {
      var c = el.childNodes[i];
      if (c.nodeType !== 1) continue;
      if (test(c)) out.push(c);
      else find(c, test, out);
    }
    return out;
  }

  function texts(el, out) {
    for (var i = 0; i < el.childNodes.length; i++) {
      var c = el.childNodes[i];
      if (c.nodeType === 3) out.push(c);
      else if (c.nodeType === 1) texts(c, out);
    }
    return out;
  }

  /* Replaces the prefix in all the text of an element. Highlighted code splits a line into many pieces of text, so an address can span several: the
     replacement goes into the first piece and the rest of the old prefix is removed from the others. Returns the number of addresses replaced. */
  function swap(el, prefix) {
    var nodes = texts(el, []), all = "", spans = [];
    nodes.forEach(function (n) { spans.push({ node: n, start: all.length, len: n.nodeValue.length }); all += n.nodeValue; });
    var hits = [], m;
    WRITTEN.lastIndex = 0;
    while ((m = WRITTEN.exec(all))) hits.push(m.index + m[1].length);
    for (var i = hits.length - 1; i >= 0; i--) {
      var s = hits[i], e = s + PREFIX_LEN, placed = false;
      spans.forEach(function (o) {
        var a = Math.max(s, o.start), b = Math.min(e, o.start + o.len);
        if (a >= b) return;
        var v = o.node.nodeValue;
        o.node.nodeValue = v.slice(0, a - o.start) + (placed ? "" : prefix) + v.slice(b - o.start);
        placed = true;
      });
    }
    return hits.length;
  }

  function run(doc) {
    if (doc.getElementById("setup-wizard")) return;
    var content = find(doc.body, function (el) { return cls(el).indexOf(" md-content ") !== -1; }, [])[0];
    if (!content) return;
    var prefix = pick();
    find(content, function (el) { return el.tagName === "PRE"; }, []).forEach(function (pre) {
      if (!swap(pre, prefix)) return;
      var block = pre.parentNode && cls(pre.parentNode).indexOf(" highlight ") !== -1 ? pre.parentNode : pre;
      var note = doc.createElement("p");
      note.className = "example-ip-note";
      note.textContent = NOTE;
      block.parentNode.insertBefore(note, block.nextSibling);
    });
    swap(content, prefix);
  }

  run(document);
})();
