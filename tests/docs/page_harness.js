/* Runs the site's page scripts in node, on a small stand-in for the browser's document, for tests/docs/test_page_scripts.py.
   It has only what the scripts use: elements and text, attributes, events that bubble, and the download path (Blob and object URLs).
   Usage: node page_harness.js <scenario> [argument], where the scenario is one of the functions at the bottom; it prints one JSON object. */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { webcrypto } = require("crypto");

const SCRIPTS = path.join(__dirname, "..", "..", "docs", "assets", "javascripts");

class Node_ {
  constructor(type) { this.nodeType = type; this.childNodes = []; this.parentNode = null; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const list = this.parentNode.childNodes;
    return list[list.indexOf(this) + 1] || null;
  }
  get firstChild() { return this.childNodes[0] || null; }
}

class Text_ extends Node_ {
  constructor(value) { super(3); this.nodeValue = String(value); }
  get textContent() { return this.nodeValue; }
}

class Element_ extends Node_ {
  constructor(doc, tag) {
    super(1);
    this.ownerDocument = doc;
    this.tagName = tag.toUpperCase();
    this.attributes = {};
    this.listeners = {};
    this.style = {};
    this.value = "";
    this.open = false;
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get id() { return this.getAttribute("id") || ""; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) {
    this.childNodes.forEach((c) => { c.parentNode = null; });
    this.childNodes = [];
    if (v !== "" && v != null) this.appendChild(new Text_(v));
  }
  appendChild(c) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    this.childNodes.push(c);
    return c;
  }
  insertBefore(c, ref) {
    if (!ref) return this.appendChild(c);
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    this.childNodes.splice(this.childNodes.indexOf(ref), 0, c);
    return c;
  }
  removeChild(c) {
    this.childNodes.splice(this.childNodes.indexOf(c), 1);
    c.parentNode = null;
    return c;
  }
  contains(other) {
    for (let n = other; n; n = n.parentNode) if (n === this) return true;
    return false;
  }
  addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
  dispatch(type, extra) {
    const event = Object.assign({ type: type, target: this }, extra || {});
    for (let n = this; n; n = n.parentNode) (n.listeners[type] || []).forEach((fn) => fn.call(n, event));
    (this.ownerDocument.listeners[type] || []).forEach((fn) => fn(event));
  }
  click() { this.dispatch("click"); }
  focus() { this.ownerDocument.activeElement = this; }
}

function makeDocument() {
  const doc = {
    listeners: {},
    activeElement: null,
    createElement(tag) { return new Element_(doc, tag); },
    createElementNS(ns, tag) { return new Element_(doc, tag); },
    createTextNode(v) { return new Text_(v); },
    addEventListener(type, fn) { (doc.listeners[type] = doc.listeners[type] || []).push(fn); },
    getElementById(id) { return all(doc.body).find((e) => e.id === id) || null; }
  };
  doc.body = doc.createElement("body");
  doc.body.listeners = {};
  return doc;
}

function all(el, out = []) {
  el.childNodes.forEach((c) => { if (c.nodeType === 1) { out.push(c); all(c, out); } });
  return out;
}

function el(doc, tag, attrs, kids) {
  const e = doc.createElement(tag);
  Object.keys(attrs || {}).forEach((k) => e.setAttribute(k, attrs[k]));
  (kids || []).forEach((k) => e.appendChild(typeof k === "string" ? doc.createTextNode(k) : k));
  return e;
}

/* Loads scripts into a fresh window. Downloads are kept in `saved`. */
function load(doc, names, storage) {
  const saved = [];
  const listeners = {};
  const window = {
    addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    crypto: webcrypto,
    isSecureContext: false,
    sessionStorage: storage,
    SECURE_VPS_RELEASE: { tag: "v9.9.9", commit: "0".repeat(40) }
  };
  const context = vm.createContext({
    window: window,
    document: doc,
    navigator: { userAgent: "Mozilla/5.0 (Windows NT 10.0)" },
    location: { href: "https://example.com/Ansible-Secure-VPS/setup/" },
    URL: Object.assign(function (u, base) { return new URL(u, base); }, {
      createObjectURL: (blob) => { saved.push(blob); return "blob:" + saved.length; },
      revokeObjectURL: () => {}
    }),
    Blob: class { constructor(parts, opts) { this.parts = parts; this.type = opts.type; } },
    Uint8Array: Uint8Array,
    Uint32Array: Uint32Array,
    setTimeout: () => 0
  });
  names.forEach((n) => vm.runInContext(fs.readFileSync(path.join(SCRIPTS, n), "utf8"), context, { filename: n }));
  /* True when the page asks the browser to hold the reader back. */
  saved.asksBeforeLeaving = () => {
    const event = { type: "beforeunload", prevented: false, preventDefault() { this.prevented = true; } };
    (listeners.beforeunload || []).forEach((fn) => fn(event));
    return event.prevented;
  };
  return saved;
}

function blobText(blob) {
  const p = blob.parts[0];
  return typeof p === "string" ? p : Buffer.from(p).toString("latin1");
}

/* ---------- the setup page ---------- */

const SECRET_HOOK = "https://discord.com/api/webhooks/1234/SECRET-HOOK-";
const SECRET_PING = "https://hc-ping.com/SECRET-PING-VALUE";
const SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOnlyAFakeKeyForThePageTestsAAAAAAAAAAAAAAAAAAAA admin@test";
const DEV_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherFakeKeyForThePageTestsAAAAAAAAAAAAAAAAAA agent@test";
const WG_PUBLIC = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFAKEPUB0=";

function setupPage() {
  const doc = makeDocument();
  doc.body.appendChild(el(doc, "div", { id: "setup-wizard", class: "wizard" }));
  const saved = load(doc, ["setup.js"], null);
  const root = doc.getElementById("setup-wizard");
  const find = (test) => all(root).find(test);
  const button = (text) => find((e) => e.tagName === "BUTTON" && e.textContent === text);
  const title = () => find((e) => e.tagName === "H2").textContent;
  function fill() {
    all(root).filter((e) => e.tagName === "INPUT").forEach((input) => {
      const name = input.parentNode.childNodes[0].childNodes[0].nodeValue;
      const values = { "SSH Key": SSH_KEY, "WireGuard Key": WG_PUBLIC, "Its SSH Key": DEV_KEY, "Ping Link": SECRET_PING };
      const value = values[name] || (["Uptime", "System", "Security", "Digest"].indexOf(name) !== -1 ? SECRET_HOOK + name : null);
      if (value) { input.value = value; input.dispatch("input"); }
    });
  }
  return { doc, root, saved, find, button, title, fill };
}

function iconButton(p) { return all(p.root).find((e) => e.getAttribute("aria-label") === "Save your steps" && e.tagName === "BUTTON"); }

const scenarios = {
  /* Every addon on, every box filled, walked to the end; then both files are saved. */
  finished() {
    const p = setupPage();
    const steps = [];
    for (let i = 0; i < 40 && p.title() !== "Done"; i++) {
      steps.push(p.title());
      if (p.title() === "Optional Addons") ["Netdata", "Encrypted DNS", "Dev Account"].forEach((name) => p.button(name).click());
      p.fill();
      p.button("Next").click();
    }
    steps.push(p.title());
    const before = p.saved.length;
    iconButton(p).click();
    const menuOpen = !p.find((e) => e.getAttribute("role") === "menu").hasAttribute("hidden");
    p.button("Save steps as Markdown").click();
    iconButton(p).click();
    p.button("Save steps as PDF").click();
    const partialShown = !p.find((e) => e.getAttribute("class") === "wiz-partial").hasAttribute("hidden");
    return {
      steps, menuOpen, partialShown, saves: p.saved.length - before,
      md: blobText(p.saved[0]), mdType: p.saved[0].type, pdf: blobText(p.saved[1]), pdfType: p.saved[1].type,
      page: all(p.root).map((e) => e.getAttribute("class")).filter(Boolean)
    };
  },

  /* Saved on the second step: a notice first, nothing saved until Save, and the later steps marked as to do. */
  partial() {
    const p = setupPage();
    p.button("Next").click();
    p.fill();
    iconButton(p).click();
    p.button("Save steps as Markdown").click();
    const panel = p.find((e) => e.getAttribute("class") === "wiz-partial");
    const shown = !panel.hasAttribute("hidden"), notice = panel.textContent, savedBefore = p.saved.length;
    p.button("Save").click();
    const hiddenAfter = panel.hasAttribute("hidden");
    iconButton(p).click();
    p.button("Save steps as PDF").click();
    p.button("Cancel").click();
    return { shown, notice, savedBefore, saves: p.saved.length, hiddenAfter, md: blobText(p.saved[0]) };
  },

  /* The steps typed so far are kept when the file is saved, and the page still shows the step it was on. */
  pageUnchanged() {
    const p = setupPage();
    p.button("Next").click();
    p.fill();
    const before = p.title();
    iconButton(p).click();
    p.button("Save steps as Markdown").click();
    p.button("Save").click();
    p.button("Next").click();
    return { before, after: p.title() };
  },

  /* Each key of the list (JSON) in both key boxes, the dev account's with another body: what the page says about it, whether Next goes on, and the
     two lines of the variables file. */
  keys(list) {
    return JSON.parse(list).map((key) => {
      const p = setupPage();
      const seen = { key, messages: [], stopped: null };
      for (let i = 0; i < 40 && p.title() !== "Your Config"; i++) {
        const step = p.title();
        if (step === "Optional Addons") p.button("Dev Account").click();
        p.fill();
        all(p.root).filter((e) => e.tagName === "INPUT" && /SSH Key$/.test(e.parentNode.childNodes[0].childNodes[0].nodeValue)).forEach((input) => {
          input.value = step === "Dev Account" ? key.replace("OnlyAFake", "OtherFake") : key;
          input.dispatch("input");
          seen.messages.push(input.parentNode.childNodes[2].textContent);
        });
        p.button("Next").click();
        if (p.title() === step) { seen.stopped = step; return seen; }
      }
      const file = p.find((e) => e.tagName === "CODE").textContent;
      seen.lines = file.split("\n").filter((l) => /^accounts_(admin|agent)_pubkey: /.test(l));
      return seen;
    });
  },

  /* The browser's question before leaving: not on an untouched page, from the first typed letter on, and no longer at Done. */
  leaving() {
    const p = setupPage();
    const untouched = p.saved.asksBeforeLeaving();
    p.button("Next").click();
    const onlyClicked = p.saved.asksBeforeLeaving();
    p.fill();
    const typed = p.saved.asksBeforeLeaving();
    for (let i = 0; i < 40 && p.title() !== "Done"; i++) { p.fill(); p.button("Next").click(); }
    return { untouched, onlyClicked, typed, end: p.title(), done: p.saved.asksBeforeLeaving() };
  },

  /* The dev account's step: the key commands per system, and the reader's own key (also with another comment) pasted a second time. */
  devKey() {
    const p = setupPage();
    const commands = () => all(p.root).filter((e) => e.tagName === "CODE").map((e) => e.textContent);
    const seen = { own: {}, second: {}, refused: [], links: [] };
    const perSystem = (into) => ["Windows", "macOS", "Linux"].forEach((os) => { p.button(os).click(); into[os] = commands().filter((c) => /ed25519/.test(c)); });
    const links = () => all(p.root).filter((e) => e.tagName === "A").forEach((a) => seen.links.push([a.getAttribute("target"), a.getAttribute("rel")]));
    for (let i = 0; i < 40 && p.title() !== "Dev Account"; i++) {
      if (p.title() === "Optional Addons") p.button("Dev Account").click();
      if (p.title() === "Your Keys") perSystem(seen.own);
      p.fill();
      links();
      p.button("Next").click();
    }
    perSystem(seen.second);
    [SSH_KEY, SSH_KEY.replace("admin@test", "other@test"), DEV_KEY].forEach((key) => {
      const input = all(p.root).filter((e) => e.tagName === "INPUT")[1];
      input.value = key;
      input.dispatch("input");
      const message = input.parentNode.childNodes[2].textContent;
      p.button("Next").click();
      seen.refused.push([message, p.title()]);
    });
    for (let i = 0; i < 40 && p.title() !== "Done"; i++) { links(); p.fill(); p.button("Next").click(); }
    links();
    return seen;
  },

  /* ---------- the guide pages ---------- */

  guide() {
    const store = {};
    const storage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
    function page() {
      const d = makeDocument();
      const code = el(d, "code", {}, [el(d, "span", { class: "n" }, ["ping "]), el(d, "span", { class: "mi" }, ["10"]), el(d, "span", { class: "o" }, [".0"]),
        el(d, "span", {}, [".0.1"]), "\n", "ssh admin@10.0.0.1\n", "AllowedIPs = 110.0.0.1/32, 10.0.0.0/8\n"]);  // privacy:allow inputs for the prefix check
      const block = el(d, "div", { class: "language-bash highlight" }, [el(d, "pre", {}, [code])]);
      const plain = el(d, "div", { class: "highlight" }, [el(d, "pre", {}, [el(d, "code", {}, ["sudo reboot\n"])])]);
      const prose = el(d, "p", {}, ["Examples use ", el(d, "code", {}, ["10.0.0.0/24"]), ", the server at 10.0.0.1."]);
      d.body.appendChild(el(d, "div", { class: "md-content" }, [el(d, "article", {}, [prose, block, plain])]));
      load(d, ["example-addresses.js"], storage);
      const notes = all(d.body).filter((e) => e.getAttribute("class") === "example-ip-note");
      return {
        code: code.textContent, prose: prose.textContent, notes: notes.map((n) => n.textContent),
        noteAfterBlock: block.nextSibling === notes[0], plainBlockNote: plain.nextSibling !== null
      };
    }
    const first = page(), second = page();
    const setup = makeDocument();
    setup.body.appendChild(el(setup, "div", { class: "md-content" }, [el(setup, "div", { id: "setup-wizard" }), el(setup, "pre", {}, [el(setup, "code", {}, ["ping 10.0.0.1"])])]));
    load(setup, ["example-addresses.js"], storage);
    return { first, second, stored: store["secure-vps-example-net"], setupPage: all(setup.body).find((e) => e.tagName === "CODE").textContent };
  },

  /* Session storage turned off (or holding a value that is not one of ours): a new valid network, and no error. */
  guideNoStorage() {
    const results = [];
    for (let i = 0; i < 200; i++) {
      const d = makeDocument();
      const code = el(d, "code", {}, ["ping 10.0.0.1"]);
      d.body.appendChild(el(d, "div", { class: "md-content" }, [el(d, "pre", {}, [code])]));
      const storage = i % 2 ? { getItem: () => { throw new Error("off"); }, setItem: () => { throw new Error("off"); } }
        : { getItem: () => "10.0.0.", setItem: () => {} };
      load(d, ["example-addresses.js"], storage);
      results.push(code.textContent);
    }
    return { results };
  }
};

process.stdout.write(JSON.stringify(scenarios[process.argv[2]](process.argv[3])));
