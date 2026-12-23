/* The step-by-step setup page. It builds your variables file and the commands to run, entirely in this page: nothing you type is sent anywhere or put in
   the address, and nothing is saved unless you download your steps (the download leaves the webhook and ping links out). Every value is written into
   the page with textContent, never as HTML. */
(function () {
  "use strict";

  var root = document.getElementById("setup-wizard");
  if (!root) return;

  var REL = window.SECURE_VPS_RELEASE || {};
  var WORKDIR = "/opt/secure-vps";
  var SECRETS = WORKDIR + "/secrets";
  var PLAYBOOK = "ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.";
  var WG_PORT = 51820;
  var APT = "sudo apt-get -o DPkg::Lock::Timeout=900 ";

  /* The same rule the accounts role applies to a public key line: the type, the body and any comment. */
  var KEY_RE = /^((?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519[@]openssh\.com|sk-ecdsa-sha2-nistp256[@]openssh\.com) [A-Za-z0-9+\/]{40,}={0,3})(?: (.*))?$/;
  var WG_RE = /^[A-Za-z0-9+\/]{43}=$/;
  var HOOK_RE = /^https:\/\/(ptb\.|canary\.)?(discord|discordapp)\.com\/api\/webhooks\/\S+$/;
  var HTTPS_RE = /^https:\/\/\S+$/;
  var IFACE_RE = /^[A-Za-z0-9._-]{1,15}$/;
  var USER_RE = /^[a-z_][a-z0-9_-]{0,30}$/;
  /* The same rule the preflight role applies: a private /24 network address. */
  var NET_RE = /^(10\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(25[0-5]|2[0-4]\d|1?\d?\d)|172\.(1[6-9]|2\d|3[01])\.(25[0-5]|2[0-4]\d|1?\d?\d))\.0\/24$/;

  /* A tunnel network picked at random for each setup. Home routers and VPN apps mostly use 10.0 to 10.63 (10.0.0.x, 10.0.1.x, 10.8.0.x, 10.10.x.x),
     so the second number starts at 64. Fresh each time the page opens; nothing is stored. */
  function randomNet() {
    var r = new Uint32Array(2);
    (window.crypto || window.msCrypto).getRandomValues(r);
    return "10." + (64 + r[0] % 187) + "." + (1 + r[1] % 254) + ".0/24";
  }
  var EXAMPLE_NET = randomNet();

  var CHANNELS = [
    ["uptime", "Uptime", "The back online notice"],
    ["system", "System", "Health and system events"],
    ["security", "Security", "Logins and security events"],
    ["digest", "Digest", "The daily report"]
  ];

  var ua = navigator.userAgent || "";
  var S = {
    i: 0,
    wg: true,
    subnet: randomNet(),
    key: "",
    peer: "",
    os: /Win/.test(ua) ? "Windows" : (/Mac/.test(ua) ? "macOS" : "Linux"),
    on: { discord: true, heartbeat: true, netdata: false, dns: false, devacct: false, firewall: true },
    hook: { uptime: "", system: "", security: "", digest: "" },
    hb: "",
    iface: "eth0",
    devUser: "agent",
    devKey: "",
    devSudo: false,
    open: {}
  };

  var uid = 0;

  /* The optional steps, which carry the skip button. Each one is named like the addon it belongs to. */
  var OPTIONAL = { discord: true, heartbeat: true, dns: true, devacct: true, firewall: true };
  var HIDDEN = "Hidden on screen. Copy pastes the real link.";
  var NO_CMDLINE = "Never put the links on a command line. The audit log records them.";
  var IP_NOTE = "Not your IP. Random private addresses for your tunnel.";

  /* True while the steps are being written into a download: the secret links are then replaced by placeholders, whether they were typed or not. */
  var EXPORTING = false;

  /* ---------- small helpers ---------- */

  /* The tunnel addresses come from the network on the WireGuard step: the server takes .1 and your device .2. */
  function prefix() { return S.subnet.replace(/\.0\/24$/, ""); }
  function tunnelServer() { return prefix() + ".1"; }
  function tunnelDevice() { return prefix() + ".2"; }

  function h(tag, props, kids) {
    var e = document.createElement(tag);
    Object.keys(props || {}).forEach(function (k) {
      var v = props[k];
      if (k === "cls") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
    });
    (kids || []).forEach(function (c) {
      if (c != null) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return e;
  }

  function link(text, href) {
    return h("a", { href: href, target: "_blank", rel: "noopener", title: "Opens in a new tab", text: text });
  }

  /* A sentence with links: strings stay text, [text, href] pairs become links. */
  function line(parts, cls) {
    return h("p", { cls: cls || "wiz-line" }, parts.map(function (x) {
      return typeof x === "string" ? x : link(x[0], x[1]);
    }));
  }

  function icon(d) {
    var NS = "http://www.w3.org/2000/svg"; // privacy:allow the standard SVG namespace
    var svg = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    p.setAttribute("d", d);
    svg.appendChild(p);
    return svg;
  }

  function show(el, on) {
    if (on) el.removeAttribute("hidden");
    else el.setAttribute("hidden", "");
  }

  /* Under the commands that hold tunnel addresses, so nobody takes one for their own IP or a leak. */
  function ipNote() {
    return h("p", { cls: "wiz-note", text: IP_NOTE });
  }

  function tip(text) {
    return h("span", { cls: "wiz-tip", tabindex: "0", role: "img", title: text, "aria-label": text, text: "i" });
  }

  function label(text, tipText, forId) {
    return h("label", { cls: "wiz-label", "for": forId || false }, [text, tipText ? tip(tipText) : null]);
  }

  function copyText(text, btn) {
    function done() {
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = "Copy"; }, 1500);
    }
    function fallback() {
      var t = h("textarea", { cls: "wiz-offscreen", "aria-hidden": "true", tabindex: "-1" });
      t.value = text;
      document.body.appendChild(t);
      t.select();
      try { document.execCommand("copy"); done(); } catch (e) { btn.textContent = "Select and copy"; }
      document.body.removeChild(t);
    }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
    else fallback();
  }

  /* `shown` is what the page displays when it differs from what Copy puts on the clipboard (a secret link, hidden on screen). */
  function code(text, shown) {
    var btn = h("button", { type: "button", cls: "wiz-copy", text: "Copy", "aria-label": "Copy to clipboard" });
    btn.addEventListener("click", function () { copyText(text, btn); });
    return h("div", { cls: "wiz-code" }, [h("pre", {}, [h("code", { text: shown == null ? text : shown })]), btn]);
  }

  /* A secret link with its last part replaced by dots. */
  function hide(url) {
    return url.replace(/[^\/]*$/, "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
  }

  function disclosure(key, summary, build) {
    var d = h("details", { cls: "wiz-details" }, [h("summary", { text: summary }), h("div", { cls: "wiz-details-body" }, build())]);
    if (S.open[key]) d.open = true;
    d.addEventListener("toggle", function () { S.open[key] = d.open; });
    return d;
  }

  function trouble(key, build) {
    return disclosure(key, "Something went wrong?", build);
  }

  function osBar() {
    return h("div", { cls: "wiz-seg", role: "group", "aria-label": "Your computer" }, ["Windows", "macOS", "Linux"].map(function (o) {
      return h("button", { type: "button", "aria-pressed": S.os === o ? "true" : "false", text: o, onclick: function () { S.os = o; render(false); } });
    }));
  }

  /* A text box with a live check. check(value) returns [ok, message] or null; set(value) stores it. */
  function field(o) {
    var id = "wiz-f" + (++uid);
    var input = h("input", { id: id, type: o.secret ? "password" : "text", "data-lpignore": o.secret ? "true" : false, "data-1p-ignore": o.secret ? "true" : false, placeholder: o.ph || "", autocomplete: "off", autocapitalize: "off", spellcheck: "false", cls: o.mono === false ? "" : "wiz-mono" });
    input.value = o.value || "";
    var msg = h("p", { cls: "wiz-msg", "aria-live": "polite" });
    function show() {
      var v = input.value.trim();
      var r = v && o.check ? o.check(v) : null;
      msg.textContent = r ? r[1] : "";
      msg.className = "wiz-msg" + (r ? (r[0] ? " ok" : " bad") : "");
    }
    input.addEventListener("input", function () {
      o.set(input.value.trim());
      show();
      if (o.onchange) o.onchange();
    });
    show();
    return h("div", { cls: "wiz-field" }, [label(o.label, o.tip, id), input, msg]);
  }

  function keyCheck(v) {
    if (/PRIVATE KEY/.test(v)) return [false, "That is a private key. Paste the .pub line."];
    return KEY_RE.test(v) ? [true, "Valid key"] : [false, "Not a public key"];
  }

  function isKey(v) { return KEY_RE.test(v) && !/PRIVATE KEY/.test(v); }

  /* The same key in both boxes, whatever the comments say. */
  function sameKey(a, b) { return isKey(a) && isKey(b) && KEY_RE.exec(a)[1] === KEY_RE.exec(b)[1]; }

  /* The key as it goes into the variables file. The comment is only a label, and Windows writes a backslash into it for a domain account: one with
     anything but plain characters is left out, so it cannot break the file. Empty when the box does not hold a key. */
  function keyLine(v) {
    var m = isKey(v) ? KEY_RE.exec(v) : null;
    return !m ? "" : /^[A-Za-z0-9@._-]+$/.test(m[2] || "") ? m[0] : m[1];
  }

  /* ---------- the help panels ---------- */

  /* `file` is the name of the key file. Without one ssh-keygen picks its usual name; the dev account's key needs its own, or it replaces the reader's. */
  function keyHelp(file) {
    var win = S.os === "Windows", dir = win ? "$env:USERPROFILE\\.ssh\\" : "~/.ssh/";
    return [
      osBar(),
      h("p", { cls: "wiz-line", text: (win ? "Open PowerShell" : (S.os === "macOS" ? "Open Terminal" : "Open a terminal")) + " on your computer and run:" }),
      code("ssh-keygen -t ed25519" + (file ? " -f " + dir + file : "")),
      h("p", { cls: "wiz-line", text: file ? "Set a passphrase when asked. Then show its public key:" : "Keep the default file location. Set a passphrase when asked. Then show your public key:" }),
      code((win ? "Get-Content " : "cat ") + dir + (file || "id_ed25519") + ".pub"),
      h("p", { cls: "wiz-line", text: "Paste the line it prints." })
    ];
  }

  function wgHelp() {
    if (S.os === "Linux") {
      return [
        osBar(),
        h("p", { cls: "wiz-line", text: "Open a terminal on your computer and run:" }),
        code("wg genkey | tee privatekey | wg pubkey > publickey\ncat publickey"),
        h("p", { cls: "wiz-line", text: "Paste the line it prints. Keep the privatekey file to yourself." })
      ];
    }
    return [
      osBar(),
      line(["Install the ", ["WireGuard app", "https://www.wireguard.com/install/"], ", choose Add Empty Tunnel and copy its public key."])
    ];
  }

  /* ---------- the variables file ---------- */

  function config() {
    var L = [];
    L.push("accounts_admin_pubkey: \"" + (keyLine(S.key) || "<your SSH public key>") + "\"");
    L.push("secure_vps_wireguard_manage: " + S.wg);
    if (S.wg) {
      L.push("accounts_key_from: \"" + tunnelDevice() + "\"");
      L.push("secure_vps_tunnel_subnet: " + S.subnet);
      L.push("wireguard_bootstrap_peers:");
      L.push("  - name: my device");
      L.push("    public_key: \"" + (S.peer || "<your WireGuard public key>") + "\"");
      L.push("    address: " + tunnelDevice() + "/32");
      L.push("monitoring_agent_allowed_sources: [\"" + tunnelDevice() + "\"]");
    }
    L.push("secure_vps_netdata_enabled: " + S.on.netdata);
    L.push("secure_vps_dns_dot_enabled: " + S.on.dns);
    if (S.on.dns) L.push("secure_vps_primary_iface: " + S.iface);
    var comps = ["security", "boot", "digest"];
    if (S.on.heartbeat) comps.push("heartbeat");
    comps.push("health");
    L.push("monitoring_agent_components: [" + comps.join(", ") + "]");
    if (S.on.discord) L.push("monitoring_agent_webhooks_file: " + SECRETS + "/webhooks.env");
    if (S.on.heartbeat) L.push("monitoring_agent_heartbeat_url_file: " + SECRETS + "/heartbeat.url");
    if (S.on.devacct) {
      L.push("accounts_agent_enabled: true");
      L.push("accounts_agent_user: " + S.devUser);
      L.push("accounts_agent_pubkey: \"" + (keyLine(S.devKey) || "<the dev account's SSH public key>") + "\"");
      L.push("accounts_agent_passwordless_sudo: " + S.devSudo);
      L.push("monitoring_agent_agent_users: [" + S.devUser + "]");
    }
    L.push("verify_baseline_expect_monitoring: true");
    return L.join("\n");
  }

  function requirements() {
    return [
      "cat > requirements.yml <<'EOF'",
      "collections:",
      "  - name: https://github.com/LuunaVR/Ansible-Secure-VPS.git",
      "    type: git",
      "    version: \"" + (REL.commit || "") + "\"   # " + (REL.tag || ""),
      "EOF"
    ].join("\n");
  }

  /* ---------- the steps ---------- */

  function hooksValid() {
    return CHANNELS.every(function (c) { return HOOK_RE.test(S.hook[c[0]]); });
  }

  function steps() {
    var a = ["wg", "keys", "addons", "install"];
    if (S.on.discord) a.push("discord");
    if (S.on.heartbeat) a.push("heartbeat");
    if (S.on.dns) a.push("dns");
    if (S.on.devacct) a.push("devacct");
    a = a.concat(S.wg ? ["config", "tunnel", "run", "confirm", "verify"] : ["config", "run", "confirm", "verify"]);
    if (S.on.firewall) a.push("firewall");
    return a.concat(["reboot", "done"]);
  }

  var TITLES = {
    wg: "WireGuard", keys: "Your Keys", addons: "Optional Addons", install: "Install", discord: "Discord Alerts", heartbeat: "Heartbeat",
    dns: "Encrypted DNS", devacct: "Dev Account", config: "Your Config", tunnel: "Tunnel", run: "Run", confirm: "Confirm", verify: "Verify",
    firewall: "Provider Firewall", reboot: "Reboot", done: "Done"
  };

  var BUILD = {};

  BUILD.wg = function (b) {
    var opts = [
      [true, "WireGuard (Recommended)", "SSH hidden from the internet"],
      [false, "No WireGuard", "SSH open to the internet, key-only"]
    ];
    b.appendChild(h("div", { cls: "wiz-choice", role: "group", "aria-label": "WireGuard" }, opts.map(function (o) {
      return h("button", { type: "button", "aria-pressed": S.wg === o[0] ? "true" : "false", title: o[2], text: o[1], onclick: function () { S.wg = o[0]; render(false); } });
    })));
    if (S.wg) {
      b.appendChild(field({
        label: "Tunnel Network", tip: "Picked at random so it won't clash with your home network", value: S.subnet, ph: EXAMPLE_NET,
        set: function (v) { S.subnet = v; },
        check: function (v) { return NET_RE.test(v) ? [true, "Looks right"] : [false, "A private /24 network, such as " + EXAMPLE_NET]; }
      }));
    }
  };

  BUILD.keys = function (b) {
    b.appendChild(field({ label: "SSH Key", tip: false, value: S.key, ph: "ssh-ed25519 AAAA...", check: keyCheck, set: function (v) { S.key = v; } }));
    b.appendChild(disclosure("keyhelp", "Don't have one?", function () { return keyHelp(); }));
    if (S.wg) {
      b.appendChild(field({
        label: "WireGuard Key", value: S.peer, ph: "Public key from the app", set: function (v) { S.peer = v; },
        check: function (v) { return WG_RE.test(v) ? [true, "Valid key"] : [false, "Not a WireGuard public key"]; }
      }));
      b.appendChild(disclosure("wghelp", "Don't have one?", wgHelp));
    }
  };

  BUILD.addons = function (b) {
    var items = [
      ["discord", "Discord Alerts", "Alerts and reports in Discord"],
      ["heartbeat", "Heartbeat", "Warns you if the server goes silent"],
      ["netdata", "Netdata", "Live dashboard, reachable only through the tunnel"],
      ["dns", "Encrypted DNS", "DNS over TLS. Rolls back if lookups fail"],
      ["devacct", "Dev Account", "A separate login for scripts and tools"],
      ["firewall", "Provider Firewall", "An outer firewall in your provider's panel"]
    ];
    b.appendChild(h("div", { cls: "wiz-chips", role: "group", "aria-label": "Optional Addons" }, items.map(function (x) {
      return h("button", { type: "button", "aria-pressed": S.on[x[0]] ? "true" : "false", title: x[2], text: x[1], onclick: function () { S.on[x[0]] = !S.on[x[0]]; render(false); } });
    })));
  };

  BUILD.install = function (b) {
    b.appendChild(h("p", { cls: "wiz-line", text: "On your fresh Ubuntu 26.04 server" }));
    b.appendChild(label("Install the tools", "A new server updates itself first. These wait for it."));
    b.appendChild(code(APT + "update\n" + APT + "install -y git\n" + APT + "install -y --no-install-recommends ansible-core"));
    b.appendChild(label("Become root"));
    b.appendChild(code("sudo -i"));
    b.appendChild(label("Pin this release", "Pinned by commit id, so it cannot change under you"));
    b.appendChild(code("install -d -m 0700 " + WORKDIR + "\ncd " + WORKDIR + "\n" + requirements()));
    b.appendChild(label("Install it"));
    b.appendChild(code("ansible-galaxy collection install -r requirements.yml -p collections\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\""));
  };

  BUILD.discord = function (b) {
    b.appendChild(line(["In Discord, make four channels. In each, open Channel settings, Integrations, Webhooks and copy the link. ", ["How to make a webhook", "https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks"]]));
    var out = h("div", { cls: "wiz-out" });
    function refresh() {
      out.textContent = "";
      if (!EXPORTING && !hooksValid()) return;
      out.appendChild(label("On the server, as root"));
      out.appendChild(code("install -d -m 0700 " + SECRETS + "\ninstall -m 0600 /dev/null " + SECRETS + "/webhooks.env\nnano " + SECRETS + "/webhooks.env"));
      out.appendChild(label("Paste this into the file", EXPORTING ? NO_CMDLINE : HIDDEN + " " + NO_CMDLINE));
      function lines(f) { return CHANNELS.map(function (c) { return "VPS_" + c[0].toUpperCase() + "=" + f(S.hook[c[0]], c); }).join("\n"); }
      if (EXPORTING) out.appendChild(code(lines(function (u, c) { return "<paste your " + c[1] + " link here>"; })));
      else out.appendChild(code(lines(function (u) { return u; }), lines(hide)));
    }
    CHANNELS.forEach(function (c) {
      b.appendChild(field({
        label: c[1], tip: c[2], secret: true, value: S.hook[c[0]], ph: "https://discord.com/api/webhooks/...", onchange: refresh,
        set: function (v) { S.hook[c[0]] = v; },
        check: function (v) { return HOOK_RE.test(v) ? [true, "Looks right"] : [false, "Not a Discord webhook link"]; }
      }));
    });
    b.appendChild(out);
    refresh();
    b.appendChild(trouble("discord", function () {
      return [h("p", { cls: "wiz-line", text: "A 401 or 404 means the link is wrong, deleted or remade." }), line([["Operate notifications", "../how-to/operate-notifications/"]])];
    }));
  };

  BUILD.heartbeat = function (b) {
    b.appendChild(line(["Make a check at ", ["Healthchecks.io", "https://healthchecks.io/"], ". Period 2 minutes, grace 3 minutes." + (S.on.discord ? " Connect it to your Uptime channel." : "")]));
    var out = h("div", { cls: "wiz-out" });
    function refresh() {
      out.textContent = "";
      if (!EXPORTING && !HTTPS_RE.test(S.hb)) return;
      out.appendChild(label("On the server, as root"));
      out.appendChild(code("install -d -m 0700 " + SECRETS + "\ninstall -m 0600 /dev/null " + SECRETS + "/heartbeat.url\nnano " + SECRETS + "/heartbeat.url"));
      out.appendChild(label("Paste this into the file", EXPORTING ? NO_CMDLINE : HIDDEN));
      out.appendChild(EXPORTING ? code("<paste your ping link here>") : code(S.hb, hide(S.hb)));
    }
    b.appendChild(field({
      label: "Ping Link", tip: "Must start with https://", secret: true, value: S.hb, ph: "https://hc-ping.com/...", onchange: refresh,
      set: function (v) { S.hb = v; },
      check: function (v) { return HTTPS_RE.test(v) ? [true, "Looks right"] : [false, "Must start with https://"]; }
    }));
    b.appendChild(out);
    refresh();
  };

  BUILD.dns = function (b) {
    b.appendChild(field({
      label: "Network Interface", tip: "Usually eth0, ens3 or similar", value: S.iface, ph: "eth0", set: function (v) { S.iface = v; },
      check: function (v) { return IFACE_RE.test(v) ? [true, ""] : [false, "Not an interface name"]; }
    }));
    b.appendChild(h("p", { cls: "wiz-line", text: "Not sure? On the server, run:" }));
    b.appendChild(code("ip route show default"));
    b.appendChild(h("p", { cls: "wiz-line", text: "The name after dev is your interface." }));
    b.appendChild(trouble("dns", function () {
      return [h("p", { cls: "wiz-line", text: "Names stop resolving? That run rolls back by itself." }), line([["Recover DNS", "../how-to/recover-dns/"]])];
    }));
  };

  BUILD.devacct = function (b) {
    b.appendChild(field({
      label: "Account Name", value: S.devUser, ph: "agent", mono: false, set: function (v) { S.devUser = v; },
      check: function (v) { return USER_RE.test(v) && v !== "admin" ? [true, ""] : [false, "Lowercase letters and digits, and not admin"]; }
    }));
    b.appendChild(field({ label: "Its SSH Key", tip: "Use a different key than your own", value: S.devKey, ph: "ssh-ed25519 AAAA...",
      check: function (v) { return sameKey(v, S.key) ? [false, "Same key as yours. Make a second one."] : keyCheck(v); }, set: function (v) { S.devKey = v; } }));
    b.appendChild(disclosure("devkeyhelp", "Don't have one?", function () { return keyHelp("dev_ed25519"); }));
    b.appendChild(h("div", { cls: "wiz-chips", role: "group", "aria-label": "Dev account options" }, [
      h("button", { type: "button", "aria-pressed": S.devSudo ? "true" : "false", title: "Permanent root without a password. Leave off unless you need it.", text: "Passwordless Sudo", onclick: function () { S.devSudo = !S.devSudo; render(false); } })
    ]));
  };

  BUILD.config = function (b) {
    b.appendChild(label("On the server, as root, create host_vars.yml", "Your public keys only. The webhook and ping links stay in their own files."));
    b.appendChild(code("cd " + WORKDIR + "\ncat > host_vars.yml <<'EOF'\n" + config() + "\nEOF"));
    if (S.wg) b.appendChild(ipNote());
    b.appendChild(label("Check it"));
    b.appendChild(code("python3 -c 'import yaml,sys; yaml.safe_load(open(\"host_vars.yml\")); print(\"ok\")'"));
  };

  /* The tunnel comes up before the baseline, so the device is proven to connect before Apply starts the 10-minute window. */
  BUILD.tunnel = function (b) {
    b.appendChild(label("On the server, as root", "Sets up WireGuard only. SSH and the rest stay as they are."));
    b.appendChild(code("cd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\"\n" + PLAYBOOK + "tunnel -e @host_vars.yml"));
    b.appendChild(label("Show the lines for your device", "Your server's public key and address, filled in"));
    b.appendChild(code("printf '%s\\n' 'Address = " + tunnelDevice() + "/32' '' '[Peer]' \"PublicKey = $(cat /etc/wireguard/wg0.pub)\" 'AllowedIPs = " + tunnelServer() +
      "/32' \"Endpoint = $(hostname -I | cut -d' ' -f1):" + WG_PORT + "\" 'PersistentKeepalive = 25'"));
    b.appendChild(osBar());
    if (S.os === "Linux") {
      b.appendChild(h("p", { cls: "wiz-line", text: "On your computer, make the tunnel file:" }));
      b.appendChild(code("sudo install -m 0600 /dev/null /etc/wireguard/secure-vps.conf\nsudo nano /etc/wireguard/secure-vps.conf"));
      b.appendChild(h("p", { cls: "wiz-line", text: "Write [Interface], then PrivateKey = and the contents of your privatekey file, then the lines. Save, then start it:" }));
      b.appendChild(code("sudo wg-quick up secure-vps"));
    } else {
      b.appendChild(h("p", { cls: "wiz-line", text: "In the WireGuard app, choose Edit on your tunnel. Paste the lines under the PrivateKey line. Save, then Activate." }));
    }
    b.appendChild(label("Test it, on your device"));
    b.appendChild(code("ping " + tunnelServer()));
    b.appendChild(ipNote());
    b.appendChild(h("p", { cls: "wiz-line", text: "Go on when it answers." }));
    b.appendChild(trouble("tunnel", function () {
      return [
        h("p", { cls: "wiz-line", text: "No answer? Check that the tunnel is on and that Endpoint is the address you connect to (the one in your provider's panel). Nothing else on the server has changed yet." }),
        line([["Connect through the tunnel", "../how-to/connect-through-the-tunnel/"]])
      ];
    }));
  };

  BUILD.run = function (b) {
    b.appendChild(h("p", { cls: "wiz-line", text: "First open your provider's console once, so you know it works." }));
    b.appendChild(h("p", { cls: "wiz-warn", role: "note", text: "Apply starts a 10-minute timer. Keep this session open and go straight to Confirm." }));
    b.appendChild(label("Preview", "Changes nothing. Look for failed=0 in the recap."));
    b.appendChild(code("cd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\"\n" + PLAYBOOK + "baseline -e @host_vars.yml --check"));
    b.appendChild(label("Apply"));
    b.appendChild(code(PLAYBOOK + "baseline -e @host_vars.yml"));
    b.appendChild(trouble("run", function () {
      return [
        h("p", { cls: "wiz-line", text: "It stopped with an error? Fix what it names and run Apply again. Repeating is safe." }),
        line(["Locked out? Use your provider console. ", ["Recover from a lockout", "../how-to/recover-from-a-lockout/"]])
      ];
    }));
  };

  BUILD.confirm = function (b) {
    if (S.wg) {
      b.appendChild(label("In a new terminal on your device"));
      b.appendChild(code("ssh admin@" + tunnelServer()));
      b.appendChild(ipNote());
    } else {
      b.appendChild(label("In a new terminal on your device"));
      b.appendChild(code("ssh admin@<your server address>"));
    }
    b.appendChild(label("In that session", "Asks you to choose the admin password"));
    b.appendChild(code("sudo secure-vps-access confirm"));
    function undo() {
      return [
        h("p", { cls: "wiz-line", text: "Can't connect? Undo it now, in the root session from the Run step:" }),
        code("secure-vps-access rollback"),
        line([["Recover from a lockout", "../how-to/recover-from-a-lockout/"]])
      ];
    }
    /* Help panels stay out of a saved file, but not this one: it may be all the reader has at hand. */
    if (EXPORTING) undo().forEach(function (n) { b.appendChild(n); });
    else b.appendChild(trouble("confirm", undo));
  };

  BUILD.verify = function (b) {
    b.appendChild(label("On the server, as root", "Skip this if you are still in the root shell from the Run step."));
    b.appendChild(code("sudo -i"));
    b.appendChild(code("cd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\""));
    b.appendChild(label("Install the monitoring"));
    b.appendChild(code(PLAYBOOK + "monitoring -e @host_vars.yml"));
    if (S.on.discord) {
      b.appendChild(label("Send a test message to every channel"));
      b.appendChild(code("sudo vpsmon-notify test"));
    }
    b.appendChild(label("Verify", "Changes nothing"));
    b.appendChild(code(PLAYBOOK + "verify -e @host_vars.yml"));
    b.appendChild(h("p", { cls: "wiz-line", text: "Done when the last line says 0 failed." }));
    if (S.on.netdata && S.wg) {
      b.appendChild(line(["Netdata, with the tunnel on: http://" + tunnelServer() + ":19999"]));
      b.appendChild(ipNote());
    }
    b.appendChild(trouble("verify", function () {
      return [
        line(["A check failed? ", ["What each check means", "../reference/verification-checks/"]]),
        h("p", { cls: "wiz-line", text: "It says details withheld? That is on purpose. To see them, run this on the server, as root:" }),
        code((S.wg ? "" : "VERIFY_TUNNEL=no ") + "bash /usr/local/lib/secure-vps/verify-baseline.sh")
      ];
    }));
  };

  /* The outer layer. It comes after Confirm, when SSH no longer needs the public port, and before Reboot, which proves the server comes back through it. */
  BUILD.firewall = function (b) {
    b.appendChild(h("p", { cls: "wiz-line", text: "In your provider's panel, make a firewall with one inbound rule:" }));
    b.appendChild(code(S.wg ? "Inbound   UDP   " + WG_PORT + "   from anywhere" : "Inbound   TCP   22   from anywhere"));
    b.appendChild(h("p", { cls: "wiz-line", text: "Nothing else inbound. Leave outbound open. Attach it to this server only." }));
    b.appendChild(label("Test it, on your device"));
    b.appendChild(code(S.wg ? "ping " + tunnelServer() : "ssh admin@<your server address> true"));
    if (S.wg) b.appendChild(ipNote());
    b.appendChild(trouble("firewall", function () {
      return [
        h("p", { cls: "wiz-line", text: "No answer? Detach the firewall in the panel, check the rule, then attach it again." }),
        line([["Security layers", "../concepts/security-layers/"]])
      ];
    }));
  };

  BUILD.reboot = function (b) {
    b.appendChild(label("On the server"));
    b.appendChild(code("sudo reboot"));
    b.appendChild(h("p", { cls: "wiz-line", text: (S.wg ? "Reconnect through the tunnel" : "Reconnect over SSH") + ", then verify again:" }));
    b.appendChild(code("sudo -i"));
    b.appendChild(code("cd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\"\n" + PLAYBOOK + "verify -e @host_vars.yml"));
    b.appendChild(trouble("reboot", function () {
      return S.on.firewall
        ? [h("p", { cls: "wiz-line", text: "Not back after 2 minutes? Detach the provider firewall in the panel, then restart the server from the panel." })]
        : [line(["Not back after 2 minutes? Use your provider console. ", ["Recover from a lockout", "../how-to/recover-from-a-lockout/"]])];
    }));
  };

  BUILD.done = function (b) {
    b.appendChild(h("p", { cls: "wiz-line", text: "Your server is set up." }));
    var items = [
      line([["Next steps", "../getting-started/next-steps/"]]),
      S.on.discord ? line([["Operate notifications", "../how-to/operate-notifications/"]]) : null,
      line([["Add a service", "../how-to/add-a-service/"]]),
      line([["Recover from a lockout", "../how-to/recover-from-a-lockout/"]])
    ];
    items.forEach(function (n) { if (n) b.appendChild(n); });
  };

  /* ---------- the checks before Next ---------- */

  function problem(id) {
    if (id === "wg" && S.wg && !NET_RE.test(S.subnet)) return "Enter a private /24 tunnel network.";
    if (id === "keys") {
      if (!isKey(S.key)) return "Paste your SSH public key.";
      if (S.wg && !WG_RE.test(S.peer)) return "Paste your WireGuard public key.";
    }
    if (id === "discord" && !hooksValid()) return "Paste all four links, or choose Skip This Addon.";
    if (id === "heartbeat" && !HTTPS_RE.test(S.hb)) return "Paste the ping link, or choose Skip This Addon.";
    if (id === "dns" && !IFACE_RE.test(S.iface)) return "Enter the interface name.";
    if (id === "devacct") {
      if (!USER_RE.test(S.devUser) || S.devUser === "admin") return "Enter a valid account name.";
      if (!isKey(S.devKey)) return "Paste the dev account's public key.";
      if (sameKey(S.devKey, S.key)) return "Same key as yours. Make a second one.";
    }
    return "";
  }

  /* ---------- saving your steps ---------- */

  /* Every step is built again, off screen, with the answers so far, and read back as a list of blocks: headings, lines, commands. Help and
     troubleshooting panels stay on the page. Secret boxes are left out, and their commands carry placeholders (see EXPORTING). */
  var NOT_YET = "<not filled in yet>";

  function hasCls(el, c) {
    return el.nodeType === 1 && (" " + (el.getAttribute("class") || "") + " ").indexOf(" " + c + " ") !== -1;
  }

  function first(el, test) {
    for (var i = 0; i < el.childNodes.length; i++) {
      var c = el.childNodes[i];
      if (c.nodeType !== 1) continue;
      if (test(c)) return c;
      var f = first(c, test);
      if (f) return f;
    }
    return null;
  }

  function runs(el) {
    var out = [];
    for (var i = 0; i < el.childNodes.length; i++) {
      var c = el.childNodes[i];
      if (c.nodeType === 3) out.push({ text: c.nodeValue });
      else if (c.tagName === "A") out.push({ text: c.textContent, link: new URL(c.getAttribute("href"), location.href).href });
      else if (c.nodeType === 1 && !hasCls(c, "wiz-tip")) out.push({ text: c.textContent });
    }
    return out;
  }

  function plain(el) {
    return runs(el).map(function (r) { return r.text; }).join("");
  }

  function collect(el, out) {
    for (var i = 0; i < el.childNodes.length; i++) {
      var c = el.childNodes[i];
      if (c.nodeType !== 1 || c.tagName === "DETAILS" || hasCls(c, "wiz-note")) continue;
      if (hasCls(c, "wiz-code")) {
        out.push({ t: "code", text: first(c, function (x) { return x.tagName === "CODE"; }).textContent });
      } else if (hasCls(c, "wiz-field")) {
        var input = first(c, function (x) { return x.tagName === "INPUT"; });
        if (input.getAttribute("type") === "password") continue;
        out.push({ t: "p", runs: [{ text: plain(first(c, function (x) { return x.tagName === "LABEL"; })) + ": ", b: true }, { text: input.value.trim() || NOT_YET, code: true }] });
      } else if (c.getAttribute("role") === "group") {
        var on = [];
        for (var j = 0; j < c.childNodes.length; j++) if (c.childNodes[j].getAttribute("aria-pressed") === "true") on.push(c.childNodes[j].textContent);
        out.push({ t: "p", runs: [{ text: c.getAttribute("aria-label") + ": ", b: true }, { text: on.length ? on.join(", ") : "None" }] });
      } else if (hasCls(c, "wiz-label")) {
        var t = first(c, function (x) { return hasCls(x, "wiz-tip"); });
        out.push({ t: "p", runs: t ? [{ text: plain(c) + ": ", b: true }, { text: t.getAttribute("title") }] : [{ text: plain(c), b: true }] });
      } else if (hasCls(c, "wiz-warn")) {
        out.push({ t: "note", runs: runs(c) });
      } else if (c.tagName === "P") {
        if (c.textContent) out.push({ t: "p", runs: runs(c) });
      } else {
        collect(c, out);
      }
    }
  }

  function stepsDoc(kind) {
    var list = steps(), out = [{ t: "h1", text: "My Secure VPS Setup" }];
    out.push({ t: "p", runs: [{ text: REL.tag ? "Release " + REL.tag + " · " : "" }, { text: "Setup page", link: location.href.split(/[?#]/)[0] }] });
    if (S.wg) out.push({ t: "p", runs: [{ text: IP_NOTE }] });
    if (kind === "pdf") out.push({ t: "p", runs: [{ text: "Long commands are cut into lines here. Copy those from the Markdown file." }] });
    EXPORTING = true;
    try {
      list.forEach(function (id, n) {
        out.push({ t: "h2", text: (n + 1) + ". " + TITLES[id] + (n > S.i ? " (to do)" : "") });
        var box = h("div");
        BUILD[id](box);
        collect(box, out);
      });
    } finally {
      EXPORTING = false;
    }
    return out;
  }

  function toMarkdown(doc) {
    function inline(rs) {
      return rs.map(function (r) {
        if (r.link) return "[" + r.text + "](" + r.link + ")";
        if (r.code) return r.text.indexOf("`") === -1 ? "`" + r.text + "`" : "`` " + r.text + " ``";
        if (r.b) {
          var t = r.text.replace(/\s+$/, "");
          return "**" + t + "**" + r.text.slice(t.length);
        }
        return r.text;
      }).join("");
    }
    return doc.map(function (x) {
      if (x.t === "h1") return "# " + x.text;
      if (x.t === "h2") return "## " + x.text;
      if (x.t === "code") return "```\n" + x.text + "\n```";
      if (x.t === "note") return "> " + inline(x.runs);
      return inline(x.runs);
    }).join("\n\n") + "\n";
  }

  /* A PDF written here, with no library: text only, in the three fonts every PDF reader has (Helvetica, Helvetica-Bold, Courier), so nothing is
     embedded. The widths are the fonts' published metrics for the printable ASCII characters, used to wrap the lines. No date or author is written. */
  var HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278,
    584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667,
    611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722,
    500, 500, 500, 334, 260, 334, 584];
  var BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333,
    584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667,
    611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778,
    556, 556, 500, 389, 280, 389, 584];
  /* The characters outside ASCII that the page writes, in the fonts' standard (WinAnsi) encoding; any other one becomes a question mark. */
  var WIN = { 8226: 149, 8211: 150, 8212: 151, 8216: 145, 8217: 146, 8220: 147, 8221: 148, 8230: 133 };

  function codes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) { i += 1; c = 63; }
      out.push(c === 9 ? 32 : (c >= 32 && c < 127) || (c >= 160 && c <= 255) ? c : WIN[c] || 63);
    }
    return out;
  }

  function pdfText(str) {
    return "(" + codes(str).map(function (c) {
      if (c === 40 || c === 41 || c === 92) return "\\" + String.fromCharCode(c);
      return c < 127 ? String.fromCharCode(c) : "\\" + ("00" + c.toString(8)).slice(-3);
    }).join("") + ")";
  }

  function textWidth(str, font, size) {
    var w = 0;
    codes(str).forEach(function (c) { w += font === "F3" ? 600 : c < 127 ? (font === "F2" ? BOLD : HELV)[c - 32] : 556; });
    return w * size / 1000;
  }

  function toPdf(doc) {
    var W = 595, H = 842, M = 56, CW = W - 2 * M;
    var INK = "0.13 0.13 0.13", LINK = "0.16 0.36 0.85";
    var pages = [], ops, annots, y;
    function num(n) { return String(Math.round(n * 100) / 100); }
    function page() { ops = []; annots = []; pages.push({ ops: ops, annots: annots }); y = H - M; }
    function room(need) { if (y - need < M) page(); }
    function text(x, base, font, size, str, rgb) {
      ops.push(rgb + " rg BT /" + font + " " + size + " Tf " + num(x) + " " + num(base) + " Td " + pdfText(str) + " Tj ET");
    }

    /* Splits the runs into lines that fit; a word wider than a line (a long key) is cut. */
    function wrap(rs, size, maxW) {
      var lines = [], line = [], lw = 0;
      function add(p) { p.w = textWidth(p.s, p.font, size); line.push(p); lw += p.w; }
      function end() { while (line.length && line[line.length - 1].s === " ") lw -= line.pop().w; lines.push(line); line = []; lw = 0; }
      rs.forEach(function (r) {
        var font = r.code ? "F3" : r.b ? "F2" : "F1";
        r.text.split(/(\s+)/).forEach(function (s) {
          if (!s) return;
          if (/^\s+$/.test(s)) { if (line.length) add({ s: " ", font: font, link: r.link }); return; }
          if (line.length && lw + textWidth(s, font, size) > maxW) end();
          while (textWidth(s, font, size) > maxW) {
            var cut = s.length;
            while (cut > 1 && textWidth(s.slice(0, cut), font, size) > maxW) cut -= 1;
            add({ s: s.slice(0, cut), font: font, link: r.link });
            end();
            s = s.slice(cut);
          }
          add({ s: s, font: font, link: r.link });
        });
      });
      if (line.length) end();
      return lines;
    }

    function para(rs, size, lead, indent) {
      wrap(rs, size, CW - indent).forEach(function (ln) {
        room(lead);
        var x = M + indent, base = y - size;
        ln.forEach(function (p) {
          text(x, base, p.font, size, p.s, p.link ? LINK : INK);
          if (p.link && p.s !== " ") annots.push([x, base - 2, x + p.w, base + size, p.link]);
          x += p.w;
        });
        y -= lead;
      });
    }

    function note(rs) {
      var size = 10, lead = 14, lines = wrap(rs, size, CW - 12);
      room(lines.length * lead + 6);
      var top = y;
      y -= 3;
      para(rs, size, lead, 12);
      y -= 3;
      ops.push("0.16 0.36 0.85 rg " + num(M) + " " + num(y) + " 3 " + num(top - y) + " re f");
      y -= 8;
    }

    var CODE_SIZE = 8.5, CODE_LEAD = 11, CODE_PAD = 5, KEEP = 12;
    function codeRows(str) {
      var per = Math.floor((CW - 2 * CODE_PAD) / (0.6 * CODE_SIZE)), rows = [];
      str.split("\n").forEach(function (l) {
        if (!l) rows.push("");
        while (l.length) { rows.push(l.slice(0, per)); l = l.slice(per); }
      });
      return rows;
    }
    /* The height a short block needs to stay whole; a long one may run on to the next page. */
    function keepHeight(str) {
      var n = codeRows(str).length;
      return n <= KEEP ? n * CODE_LEAD + 2 * CODE_PAD : CODE_LEAD * 3;
    }

    function codeBlock(str) {
      var size = CODE_SIZE, lead = CODE_LEAD, pad = CODE_PAD, rows = codeRows(str);
      room(keepHeight(str));
      var fresh = true;
      rows.forEach(function (r, i) {
        var last = i === rows.length - 1, need = lead + (fresh ? pad : 0) + (last ? pad : 0);
        if (y - need < M) { page(); fresh = true; need = lead + pad + (last ? pad : 0); }
        ops.push("0.95 0.95 0.95 rg " + num(M) + " " + num(y - need) + " " + num(CW) + " " + num(need) + " re f");
        text(M + pad, y - (fresh ? pad : 0) - size, "F3", size, r, INK);
        y -= need;
        fresh = false;
      });
      y -= 8;
    }

    page();
    doc.forEach(function (b, i) {
      var after = doc[i + 1];
      if (b.t === "h1") { para([{ text: b.text, b: true }], 18, 24, 0); y -= 4; }
      else if (b.t === "h2") { y -= 10; room(17 + 30); para([{ text: b.text, b: true }], 13, 17, 0); y -= 3; }
      else if (b.t === "code") codeBlock(b.text);
      else if (b.t === "note") note(b.runs);
      else {
        /* A line that introduces a command stays on the same page as it. */
        if (after && after.t === "code") room(wrap(b.runs, 10, CW).length * 14 + 4 + keepHeight(after.text));
        para(b.runs, 10, 14, 0);
        y -= 4;
      }
    });

    var objs = [], kids = [];
    function obj(s) { objs.push(s); return objs.length; }
    function ref(n) { return n + " 0 R"; }
    obj("<< /Type /Catalog /Pages 2 0 R >>");
    obj("");
    function font(name) { return obj("<< /Type /Font /Subtype /Type1 /BaseFont /" + name + " /Encoding /WinAnsiEncoding >>"); }
    var fonts = "<< /F1 " + ref(font("Helvetica")) + " /F2 " + ref(font("Helvetica-Bold")) + " /F3 " + ref(font("Courier")) + " >>";
    var info = obj("<< /Title " + pdfText("My Secure VPS Setup") + " >>");
    pages.forEach(function (p) {
      var stream = p.ops.join("\n");
      var content = obj("<< /Length " + stream.length + " >>\nstream\n" + stream + "\nendstream");
      var links = p.annots.map(function (a) {
        return ref(obj("<< /Type /Annot /Subtype /Link /Rect [" + a.slice(0, 4).map(num).join(" ") + "] /Border [0 0 0] /A << /S /URI /URI " + pdfText(a[4]) + " >> >>"));
      });
      kids.push(ref(obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + W + " " + H + "] /Resources << /Font " + fonts + " >> /Contents " + ref(content) +
        (links.length ? " /Annots [" + links.join(" ") + "]" : "") + " >>")));
    });
    objs[1] = "<< /Type /Pages /Kids [" + kids.join(" ") + "] /Count " + kids.length + " >>";
    var out = "%PDF-1.4\n", offsets = [];
    objs.forEach(function (o, i) { offsets.push(out.length); out += (i + 1) + " 0 obj\n" + o + "\nendobj\n"; });
    var xref = out.length;
    out += "xref\n0 " + (objs.length + 1) + "\n0000000000 65535 f \n";
    offsets.forEach(function (o) { out += ("000000000" + o).slice(-10) + " 00000 n \n"; });
    out += "trailer\n<< /Size " + (objs.length + 1) + " /Root 1 0 R /Info " + ref(info) + " >>\nstartxref\n" + xref + "\n%%EOF\n";
    var bytes = new Uint8Array(out.length);
    for (var i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i);
    return bytes;
  }

  function download(name, type, data) {
    var url = URL.createObjectURL(new Blob([data], { type: type }));
    var a = h("a", { href: url, download: name, cls: "wiz-offscreen" });
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
  }

  function save(kind) {
    var doc = stepsDoc(kind);
    if (kind === "md") download("my-secure-vps-steps.md", "text/markdown", toMarkdown(doc));
    else download("my-secure-vps-steps.pdf", "application/pdf", toPdf(doc));
  }

  /* ---------- the frame ---------- */

  var title = h("h2", { cls: "wiz-title", tabindex: "-1" });
  var saveBtn = h("button", { type: "button", cls: "wiz-save", title: "Save your steps", "aria-label": "Save your steps", "aria-haspopup": "menu", "aria-expanded": "false" },
    [icon("M5 20h14v-2H5v2zM19 9h-4V3H9v6H5l7 7 7-7z")]);
  var menu = h("div", { cls: "wiz-menu", role: "menu", hidden: true }, [
    h("button", { type: "button", role: "menuitem", text: "Save steps as Markdown", onclick: function () { ask("md"); } }),
    h("button", { type: "button", role: "menuitem", text: "Save steps as PDF", onclick: function () { ask("pdf"); } })
  ]);
  var saveWrap = h("div", { cls: "wiz-save-wrap" }, [saveBtn, menu]);
  var partial = h("div", { cls: "wiz-partial", role: "alertdialog", "aria-label": "Save your steps", hidden: true });
  var bar = h("div", { cls: "wiz-bar-fill" });
  var track = h("div", { cls: "wiz-bar", role: "progressbar", "aria-valuemin": "1" }, [bar]);
  var body = h("div", { cls: "wiz-body" });
  var err = h("p", { cls: "wiz-err", role: "alert" });
  var back = h("button", { type: "button", cls: "wiz-back", text: "Back" });
  var skip = h("button", { type: "button", cls: "wiz-skip", text: "Skip This Addon", title: "Turns this addon off. You can add it again from Optional Addons." });
  var next = h("button", { type: "button", cls: "wiz-next", text: "Next" });

  root.appendChild(h("div", { cls: "wiz-head" }, [title, saveWrap]));
  root.appendChild(track);
  root.appendChild(partial);
  root.appendChild(body);
  root.appendChild(err);
  root.appendChild(h("div", { cls: "wiz-nav" }, [back, skip, next]));

  function openMenu(on) {
    show(menu, on);
    saveBtn.setAttribute("aria-expanded", on ? "true" : "false");
    if (on) menu.firstChild.focus();
  }

  /* Before the last step, the later steps are not answered yet: say so once, then save. */
  function ask(kind) {
    openMenu(false);
    if (S.i >= steps().length - 1) { save(kind); return; }
    partial.textContent = "";
    partial.appendChild(h("p", { text: "You haven't finished yet, so later steps will have placeholders." }));
    partial.appendChild(h("div", { cls: "wiz-partial-nav" }, [
      h("button", { type: "button", cls: "wiz-next", text: "Save", onclick: function () { show(partial, false); save(kind); } }),
      h("button", { type: "button", text: "Cancel", onclick: function () { show(partial, false); } })
    ]));
    show(partial, true);
    partial.firstChild.nextSibling.firstChild.focus();
  }

  saveBtn.addEventListener("click", function () { openMenu(menu.hasAttribute("hidden")); });
  document.addEventListener("click", function (e) { if (!saveWrap.contains(e.target)) openMenu(false); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && !menu.hasAttribute("hidden")) { openMenu(false); saveBtn.focus(); }
  });

  function render(moved) {
    var list = steps();
    if (S.i > list.length - 1) S.i = list.length - 1;
    var id = list[S.i];
    body.textContent = "";
    err.textContent = "";
    show(partial, false);
    openMenu(false);
    title.textContent = TITLES[id];
    bar.style.width = ((S.i + 1) / list.length * 100) + "%";
    track.setAttribute("aria-valuemax", String(list.length));
    track.setAttribute("aria-valuenow", String(S.i + 1));
    back.style.visibility = S.i === 0 ? "hidden" : "visible";
    skip.style.display = OPTIONAL[id] ? "" : "none";
    next.style.display = id === "done" ? "none" : "";
    BUILD[id](body);
    if (moved) title.focus();
  }

  var typed = false;
  root.addEventListener("input", function () { err.textContent = ""; typed = true; });

  /* Nothing is stored, so leaving loses the answers: the browser asks first, in its own words. */
  window.addEventListener("beforeunload", function (e) {
    if (typed && S.i < steps().length - 1) { e.preventDefault(); e.returnValue = ""; }
  });

  next.addEventListener("click", function () {
    var list = steps();
    var msg = problem(list[S.i]);
    if (msg) { err.textContent = msg; return; }
    if (S.i < list.length - 1) { S.i += 1; render(true); }
  });

  back.addEventListener("click", function () {
    if (S.i > 0) { S.i -= 1; render(true); }
  });

  /* Turns the addon off. The step list shrinks, so the same position now holds the next step. What was typed stays if it is turned on again. */
  skip.addEventListener("click", function () {
    var id = steps()[S.i];
    if (OPTIONAL[id]) { S.on[id] = false; render(true); }
  });

  render(false);
})();
