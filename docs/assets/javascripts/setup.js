/* The step-by-step setup page. It builds your variables file and the commands to run, entirely in this page: nothing you type is sent anywhere, saved,
   or put in the address. Every value is written into the page with textContent, never as HTML. */
(function () {
  "use strict";

  var root = document.getElementById("setup-wizard");
  if (!root) return;

  var REL = window.SECURE_VPS_RELEASE || {};
  var WORKDIR = "/opt/secure-vps";
  var SECRETS = WORKDIR + "/secrets";
  var PLAYBOOK = "ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.";
  var TUNNEL_SUBNET = "10.0.0.0/24";
  var TUNNEL_SERVER = "10.0.0.1";
  var TUNNEL_DEVICE = "10.0.0.2";

  var KEY_RE = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+) [A-Za-z0-9+\/=]+( [^\x00-\x1f"\\]*)?$/;
  var WG_RE = /^[A-Za-z0-9+\/]{43}=$/;
  var HOOK_RE = /^https:\/\/(ptb\.|canary\.)?(discord|discordapp)\.com\/api\/webhooks\/\S+$/;
  var HTTPS_RE = /^https:\/\/\S+$/;
  var IFACE_RE = /^[A-Za-z0-9._-]{1,15}$/;
  var USER_RE = /^[a-z_][a-z0-9_-]{0,30}$/;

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
    key: "",
    peer: "",
    os: /Win/.test(ua) ? "Windows" : (/Mac/.test(ua) ? "macOS" : "Linux"),
    on: { discord: true, heartbeat: true, netdata: false, dns: false, devacct: false },
    hook: { uptime: "", system: "", security: "", digest: "" },
    hb: "",
    iface: "eth0",
    devUser: "agent",
    devKey: "",
    devSudo: false,
    show: false,
    open: {}
  };

  var uid = 0;

  /* ---------- small helpers ---------- */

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
    var external = /^https?:/.test(href);
    return h("a", { href: href, rel: external ? "noopener" : false, text: text });
  }

  /* A sentence with links: strings stay text, [text, href] pairs become links. */
  function line(parts, cls) {
    return h("p", { cls: cls || "wiz-line" }, parts.map(function (x) {
      return typeof x === "string" ? x : link(x[0], x[1]);
    }));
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

  function showToggle() {
    return h("div", { cls: "wiz-chips" }, [
      h("button", { type: "button", "aria-pressed": S.show ? "true" : "false", title: "The links stay hidden on screen unless you show them. Copy always copies the real link.", text: "Show Links", onclick: function () { S.show = !S.show; render(false); } })
    ]);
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
    var input = h("input", { id: id, type: o.secret && !S.show ? "password" : "text", "data-lpignore": o.secret ? "true" : false, "data-1p-ignore": o.secret ? "true" : false, placeholder: o.ph || "", autocomplete: "off", autocapitalize: "off", spellcheck: "false", cls: o.mono === false ? "" : "wiz-mono" });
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

  /* ---------- the help panels ---------- */

  function keyHelp() {
    var win = S.os === "Windows";
    return [
      osBar(),
      h("p", { cls: "wiz-line", text: (win ? "Open PowerShell" : (S.os === "macOS" ? "Open Terminal" : "Open a terminal")) + " on your computer and run:" }),
      code("ssh-keygen -t ed25519"),
      h("p", { cls: "wiz-line", text: "Keep the default file location. Set a passphrase when asked. Then show your public key:" }),
      code(win ? "Get-Content $env:USERPROFILE\\.ssh\\id_ed25519.pub" : "cat ~/.ssh/id_ed25519.pub"),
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
    L.push("accounts_admin_pubkey: \"" + (S.key || "ssh-ed25519 AAAA...") + "\"");
    L.push("secure_vps_wireguard_manage: " + S.wg);
    if (S.wg) {
      L.push("accounts_key_from: \"" + TUNNEL_DEVICE + "\"");
      L.push("secure_vps_tunnel_subnet: " + TUNNEL_SUBNET);
      L.push("wireguard_bootstrap_peers:");
      L.push("  - name: my device");
      L.push("    public_key: \"" + (S.peer || "<your device key>") + "\"");
      L.push("    address: " + TUNNEL_DEVICE + "/32");
      L.push("monitoring_agent_allowed_sources: [\"" + TUNNEL_DEVICE + "\"]");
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
      L.push("accounts_agent_pubkey: \"" + (S.devKey || "ssh-ed25519 AAAA...") + "\"");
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
    return a.concat(["config", "run", "confirm", "verify", "reboot", "done"]);
  }

  var TITLES = {
    wg: "WireGuard", keys: "Your Keys", addons: "Optional Addons", install: "Install", discord: "Discord Alerts", heartbeat: "Heartbeat",
    dns: "Encrypted DNS", devacct: "Dev Account", config: "Your Config", run: "Run", confirm: "Confirm", verify: "Verify", reboot: "Reboot", done: "Done"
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
  };

  BUILD.keys = function (b) {
    b.appendChild(field({ label: "SSH Key", tip: false, value: S.key, ph: "ssh-ed25519 AAAA...", check: keyCheck, set: function (v) { S.key = v; } }));
    b.appendChild(disclosure("keyhelp", "Don't have one?", keyHelp));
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
      ["devacct", "Dev Account", "A separate login for scripts and tools"]
    ];
    b.appendChild(h("div", { cls: "wiz-chips", role: "group", "aria-label": "Optional Addons" }, items.map(function (x) {
      return h("button", { type: "button", "aria-pressed": S.on[x[0]] ? "true" : "false", title: x[2], text: x[1], onclick: function () { S.on[x[0]] = !S.on[x[0]]; render(false); } });
    })));
  };

  BUILD.install = function (b) {
    b.appendChild(h("p", { cls: "wiz-line", text: "On your fresh Ubuntu 26.04 server" }));
    b.appendChild(label("Install the tools"));
    b.appendChild(code("sudo apt-get update\nsudo apt-get install -y git\nsudo apt-get install -y --no-install-recommends ansible-core"));
    b.appendChild(label("Become root"));
    b.appendChild(code("sudo -i"));
    b.appendChild(label("Pin this release", "Pinned by commit id, so it cannot change under you"));
    b.appendChild(code("install -d -m 0700 " + WORKDIR + "\ncd " + WORKDIR + "\n" + requirements()));
    b.appendChild(label("Install it"));
    b.appendChild(code("ansible-galaxy collection install -r requirements.yml -p collections\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\""));
  };

  BUILD.discord = function (b) {
    b.appendChild(line(["In Discord, make four channels. In each, open Channel settings, Integrations, Webhooks and copy the link. ", ["How to make a webhook", "https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks"]]));
    b.appendChild(showToggle());
    var out = h("div", { cls: "wiz-out" });
    function refresh() {
      out.textContent = "";
      if (!hooksValid()) return;
      out.appendChild(label("On the server, as root"));
      out.appendChild(code("install -d -m 0700 " + SECRETS + "\ninstall -m 0600 /dev/null " + SECRETS + "/webhooks.env\nnano " + SECRETS + "/webhooks.env"));
      out.appendChild(label("Paste this into the file", "Never put the links on a command line. The audit log records them."));
      function lines(f) { return CHANNELS.map(function (c) { return "VPS_" + c[0].toUpperCase() + "=" + f(S.hook[c[0]]); }).join("\n"); }
      out.appendChild(code(lines(function (u) { return u; }), S.show ? null : lines(hide)));
      if (!S.show) out.appendChild(h("p", { cls: "wiz-msg", text: "Copy pastes the real links. They stay hidden here." }));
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
    b.appendChild(h("button", { type: "button", cls: "wiz-text", text: "Add later", onclick: function () { S.on.discord = false; render(true); } }));
    b.appendChild(trouble("discord", function () {
      return [h("p", { cls: "wiz-line", text: "A 401 or 404 means the link is wrong, deleted or remade." }), line([["Operate notifications", "../how-to/operate-notifications/"]])];
    }));
  };

  BUILD.heartbeat = function (b) {
    b.appendChild(line(["Make a check at ", ["Healthchecks.io", "https://healthchecks.io/"], ". Period 2 minutes, grace 3 minutes." + (S.on.discord ? " Connect it to your Uptime channel." : "")]));
    b.appendChild(showToggle());
    var out = h("div", { cls: "wiz-out" });
    function refresh() {
      out.textContent = "";
      if (!HTTPS_RE.test(S.hb)) return;
      out.appendChild(label("On the server, as root"));
      out.appendChild(code("install -d -m 0700 " + SECRETS + "\ninstall -m 0600 /dev/null " + SECRETS + "/heartbeat.url\nnano " + SECRETS + "/heartbeat.url"));
      out.appendChild(label("Paste this into the file"));
      out.appendChild(code(S.hb, S.show ? null : hide(S.hb)));
      if (!S.show) out.appendChild(h("p", { cls: "wiz-msg", text: "Copy pastes the real link. It stays hidden here." }));
    }
    b.appendChild(field({
      label: "Ping Link", tip: "Must start with https://", secret: true, value: S.hb, ph: "https://hc-ping.com/...", onchange: refresh,
      set: function (v) { S.hb = v; },
      check: function (v) { return HTTPS_RE.test(v) ? [true, "Looks right"] : [false, "Must start with https://"]; }
    }));
    b.appendChild(out);
    refresh();
    b.appendChild(h("button", { type: "button", cls: "wiz-text", text: "Add later", onclick: function () { S.on.heartbeat = false; render(true); } }));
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
    b.appendChild(field({ label: "Its SSH Key", tip: "Use a different key than your own", value: S.devKey, ph: "ssh-ed25519 AAAA...", check: keyCheck, set: function (v) { S.devKey = v; } }));
    b.appendChild(disclosure("devkeyhelp", "Don't have one?", keyHelp));
    b.appendChild(h("div", { cls: "wiz-chips", role: "group", "aria-label": "Dev account options" }, [
      h("button", { type: "button", "aria-pressed": S.devSudo ? "true" : "false", title: "Permanent root without a password. Leave off unless you need it.", text: "Passwordless Sudo", onclick: function () { S.devSudo = !S.devSudo; render(false); } })
    ]));
  };

  BUILD.config = function (b) {
    b.appendChild(label("On the server, as root, create host_vars.yml", "Your public keys only. The webhook and ping links stay in their own files."));
    b.appendChild(code("cd " + WORKDIR + "\ncat > host_vars.yml <<'EOF'\n" + config() + "\nEOF"));
    b.appendChild(label("Check it"));
    b.appendChild(code("python3 -c 'import yaml,sys; yaml.safe_load(open(\"host_vars.yml\")); print(\"ok\")'"));
  };

  BUILD.run = function (b) {
    b.appendChild(h("p", { cls: "wiz-warn", role: "note", text: "Keep your provider console open" }));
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
      b.appendChild(label("On the server, show its key"));
      b.appendChild(code("sudo secure-vps-access status"));
      b.appendChild(line(["Add that key and the server address to the WireGuard app on your device, then turn the tunnel on. ", ["Connect through the tunnel", "../how-to/connect-through-the-tunnel/"]]));
      b.appendChild(label("In a new terminal on your device"));
      b.appendChild(code("ssh admin@" + TUNNEL_SERVER));
    } else {
      b.appendChild(label("In a new terminal on your device"));
      b.appendChild(code("ssh admin@<your server address>"));
    }
    b.appendChild(label("In that session", "Asks you to choose the admin password. Not confirmed in 10 minutes, SSH rolls back."));
    b.appendChild(code("sudo secure-vps-access confirm"));
    b.appendChild(trouble("confirm", function () {
      return [
        h("p", { cls: "wiz-line", text: "Can't connect? Wait 10 minutes. SSH rolls back by itself." }),
        line([["Recover from a lockout", "../how-to/recover-from-a-lockout/"]]),
        S.wg ? line([["Connect through the tunnel", "../how-to/connect-through-the-tunnel/"]]) : null
      ];
    }));
  };

  BUILD.verify = function (b) {
    b.appendChild(label("On the server, as root", "Skip this if you are still in the root shell from the Run step."));
    b.appendChild(code("sudo -i\ncd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\""));
    b.appendChild(label("Install the monitoring"));
    b.appendChild(code(PLAYBOOK + "monitoring -e @host_vars.yml"));
    if (S.on.discord) {
      b.appendChild(label("Send a test message to every channel"));
      b.appendChild(code("sudo vpsmon-notify test"));
    }
    b.appendChild(label("Verify", "Changes nothing"));
    b.appendChild(code(PLAYBOOK + "verify -e @host_vars.yml"));
    b.appendChild(h("p", { cls: "wiz-line", text: "Done when the last line says 0 failed." }));
    if (S.on.netdata && S.wg) b.appendChild(line(["Netdata, with the tunnel on: http://" + TUNNEL_SERVER + ":19999"]));
    b.appendChild(trouble("verify", function () {
      return [
        line(["A check failed? ", ["What each check means", "../reference/verification-checks/"]]),
        h("p", { cls: "wiz-line", text: "It says details withheld? That is on purpose. To see them, run this on the server, as root:" }),
        code((S.wg ? "" : "VERIFY_TUNNEL=no ") + "bash /usr/local/lib/secure-vps/verify-baseline.sh"),
        line(["An unexpected public listener on udp:68? ", ["Your provider uses DHCP", "../getting-started/prerequisites/#if-your-provider-assigns-the-address-by-dhcp"]])
      ];
    }));
  };

  BUILD.reboot = function (b) {
    b.appendChild(label("On the server"));
    b.appendChild(code("sudo reboot"));
    b.appendChild(h("p", { cls: "wiz-line", text: (S.wg ? "Reconnect through the tunnel" : "Reconnect over SSH") + ", then verify again:" }));
    b.appendChild(code("sudo -i\ncd " + WORKDIR + "\nexport ANSIBLE_COLLECTIONS_PATH=\"$PWD/collections\"\n" + PLAYBOOK + "verify -e @host_vars.yml"));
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
    if (id === "keys") {
      if (!isKey(S.key)) return "Paste your SSH public key.";
      if (S.wg && !WG_RE.test(S.peer)) return "Paste your WireGuard public key.";
    }
    if (id === "discord" && !hooksValid()) return "Paste all four links, or choose Add later.";
    if (id === "heartbeat" && !HTTPS_RE.test(S.hb)) return "Paste the ping link, or choose Add later.";
    if (id === "dns" && !IFACE_RE.test(S.iface)) return "Enter the interface name.";
    if (id === "devacct") {
      if (!USER_RE.test(S.devUser) || S.devUser === "admin") return "Enter a valid account name.";
      if (!isKey(S.devKey)) return "Paste the dev account's public key.";
    }
    return "";
  }

  /* ---------- the frame ---------- */

  var title = h("h2", { cls: "wiz-title", tabindex: "-1" });
  var count = h("span", { cls: "wiz-count" });
  var bar = h("div", { cls: "wiz-bar-fill" });
  var track = h("div", { cls: "wiz-bar", role: "progressbar", "aria-valuemin": "1" }, [bar]);
  var body = h("div", { cls: "wiz-body" });
  var err = h("p", { cls: "wiz-err", role: "alert" });
  var back = h("button", { type: "button", cls: "wiz-back", text: "Back" });
  var next = h("button", { type: "button", cls: "wiz-next", text: "Next" });

  root.appendChild(h("div", { cls: "wiz-head" }, [title, count]));
  root.appendChild(track);
  root.appendChild(body);
  root.appendChild(err);
  root.appendChild(h("div", { cls: "wiz-nav" }, [back, next]));

  function render(moved) {
    var list = steps();
    if (S.i > list.length - 1) S.i = list.length - 1;
    var id = list[S.i];
    body.textContent = "";
    err.textContent = "";
    title.textContent = TITLES[id];
    count.textContent = "Step " + (S.i + 1) + " of " + list.length;
    bar.style.width = ((S.i + 1) / list.length * 100) + "%";
    track.setAttribute("aria-valuemax", String(list.length));
    track.setAttribute("aria-valuenow", String(S.i + 1));
    back.style.visibility = S.i === 0 ? "hidden" : "visible";
    next.style.display = id === "done" ? "none" : "";
    BUILD[id](body);
    if (moved) title.focus();
  }

  root.addEventListener("input", function () { err.textContent = ""; });

  next.addEventListener("click", function () {
    var list = steps();
    var msg = problem(list[S.i]);
    if (msg) { err.textContent = msg; return; }
    if (S.i < list.length - 1) { S.i += 1; render(true); }
  });

  back.addEventListener("click", function () {
    if (S.i > 0) { S.i -= 1; render(true); }
  });

  render(false);
})();
