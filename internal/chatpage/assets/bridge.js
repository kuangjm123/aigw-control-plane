// AIGW bridge injected into DeepSeek's official chat-demo page:
//   - Always uses an issued VirtualKey (vk_...) stored in chat-demo:api-key
//     (never injects a placeholder key).
//   - Syncs aigw:chat-vk and optional aigw:chat-team (BYOK team scope) from
//     the Control Plane Web Console when launched directly after issuing a key.
//   - Mounts a sleek top-right model switcher backed by GET /deepseek-chat/models
//     and persists the selected model into the aigw_chat_model cookie.
(function () {
  "use strict";
  var KEY = "chat-demo:api-key";
  var CONSOLE_VK = "aigw:chat-vk";
  var TEAM_KEY = "aigw:chat-team";
  var MODEL_COOKIE = "aigw_chat_model";
  var TEAM_COOKIE = "aigw_chat_team";
  var PICKED = "aigw:chat-model";

  var store = {
    get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) {} },
    del: function (k) { try { localStorage.removeItem(k); } catch (e) {} },
  };

  function setCookie(name, val) {
    if (val) {
      document.cookie = name + "=" + encodeURIComponent(val) + "; Path=/deepseek-chat; SameSite=Strict; Max-Age=31536000";
    } else {
      document.cookie = name + "=; Path=/deepseek-chat; SameSite=Strict; Max-Age=0";
    }
  }

  // If the Control Plane Console saved a newly issued VirtualKey (vk_...)
  // and chat-demo does not have one yet, sync it in so the user lands directly
  // in chat without pasting twice. Never fabricate a placeholder key.
  var consoleVK = (store.get(CONSOLE_VK) || "").trim();
  var demoKey = (store.get(KEY) || "").trim();
  if (!demoKey && consoleVK && consoleVK.indexOf("vk_") === 0) {
    store.set(KEY, consoleVK);
  }

  var team = (store.get(TEAM_KEY) || "").trim();
  setCookie(TEAM_COOKIE, team);

  var picked = (store.get(PICKED) || "").trim();
  if (picked) setCookie(MODEL_COOKIE, picked);

  var css = [
    "#aigw-model{position:fixed;top:12px;right:64px;z-index:2147483000;font:13px/1.2 system-ui,-apple-system,sans-serif;color-scheme:inherit}",
    "#aigw-model button{all:unset;box-sizing:border-box;cursor:pointer}",
    "#aigw-model .am-btn{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 10px;border-radius:8px;max-width:260px;color:#3a3a3c;color:light-dark(#3a3a3c,#e5e5ea);background:transparent;transition:background-color .15s ease}",
    "#aigw-model .am-btn span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
    "#aigw-model .am-btn svg{flex:none;opacity:.6}",
    "@media (hover:hover) and (pointer:fine){#aigw-model .am-btn:hover{background:rgba(127,127,127,.12)}}",
    "#aigw-model .am-btn:active{transform:scale(.97)}",
    "#aigw-model .am-menu{position:absolute;top:36px;right:0;min-width:220px;max-width:min(360px,calc(100vw - 24px));max-height:min(420px,calc(100vh - 72px));overflow:auto;padding:4px;border-radius:10px;background:#fff;background:light-dark(#fff,#2c2c2e);box-shadow:0 0 0 .5px rgba(0,0,0,.12),0 8px 28px rgba(0,0,0,.16);transform-origin:top right;opacity:0;transform:scale(.95);transition:opacity .15s cubic-bezier(.23,1,.32,1),transform .15s cubic-bezier(.23,1,.32,1);pointer-events:none}",
    "#aigw-model.open .am-menu{opacity:1;transform:none;pointer-events:auto;transition-duration:.2s}",
    "#aigw-model .am-item{display:flex;align-items:center;gap:8px;width:100%;padding:7px 10px;border-radius:6px;color:#1c1c1e;color:light-dark(#1c1c1e,#f2f2f7)}",
    "#aigw-model .am-item span{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
    "#aigw-model .am-item:hover,#aigw-model .am-item:focus-visible{background:rgba(127,127,127,.14)}",
    "#aigw-model .am-item .am-on{visibility:hidden}",
    "#aigw-model .am-item[aria-checked=true] .am-on{visibility:visible}",
    "@media (max-width:640px){#aigw-model{right:56px}}",
    "@media (prefers-reduced-motion:reduce){#aigw-model .am-menu{transform:none}}",
  ].join("\n");

  var chevron = '<svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M2 3.5 5 6.5 8 3.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  var check = '<svg class="am-on" width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 6.2 5 8.5 9.5 3.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html) e.innerHTML = html;
    return e;
  }

  var styleInjected = false;
  function mount(list) {
    if (!list || !list.data || !list.data.length) return;
    var existing = document.getElementById("aigw-model");
    if (existing) existing.remove();
    var current = list.data.some(function (m) { return m.id === picked; }) ? picked : list["default"];
    if (current) {
      picked = current;
      store.set(PICKED, current);
      setCookie(MODEL_COOKIE, current);
    }
    if (!styleInjected) {
      var style = el("style");
      style.textContent = css;
      document.head.appendChild(style);
      styleInjected = true;
    }
    var box = el("div");
    box.id = "aigw-model";
    var btn = el("button", "am-btn");
    btn.setAttribute("aria-haspopup", "menu");
    btn.setAttribute("aria-expanded", "false");
    var name = el("span");
    btn.appendChild(name);
    btn.insertAdjacentHTML("beforeend", chevron);
    var menu = el("div", "am-menu");
    menu.setAttribute("role", "menu");
    var shown = function (id) {
      var m = list.data.filter(function (x) { return x.id === id; })[0];
      return (m && (m.display_name || m.id)) || id;
    };
    list.data.forEach(function (m) {
      var it = el("button", "am-item");
      it.setAttribute("role", "menuitemradio");
      it.dataset.id = m.id;
      it.title = m.id;
      var s = el("span");
      s.textContent = m.display_name || m.id;
      it.appendChild(s);
      it.insertAdjacentHTML("beforeend", check);
      it.addEventListener("click", function () {
        current = m.id;
        picked = m.id;
        store.set(PICKED, m.id);
        setCookie(MODEL_COOKIE, m.id);
        draw();
        toggle(false);
        btn.focus();
      });
      menu.appendChild(it);
    });
    function draw() {
      name.textContent = shown(current);
      btn.title = current;
      menu.querySelectorAll(".am-item").forEach(function (it) {
        it.setAttribute("aria-checked", String(it.dataset.id === current));
      });
    }
    function toggle(open) {
      box.classList.toggle("open", open);
      btn.setAttribute("aria-expanded", String(open));
      if (open) {
        var on = menu.querySelector('[aria-checked="true"]');
        if (on) { on.scrollIntoView({ block: "nearest" }); on.focus(); }
      }
    }
    btn.addEventListener("click", function () { toggle(!box.classList.contains("open")); });
    document.addEventListener("mousedown", function (e) { if (!box.contains(e.target)) toggle(false); });
    box.addEventListener("keydown", function (e) {
      if (e.key === "Escape") { toggle(false); btn.focus(); return; }
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      var items = Array.prototype.slice.call(menu.querySelectorAll(".am-item"));
      var i = items.indexOf(document.activeElement);
      if (i < 0) { toggle(true); e.preventDefault(); return; }
      i = (i + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
      items[i].focus();
      e.preventDefault();
    });
    draw();
    box.appendChild(btn);
    box.appendChild(menu);
    document.body.appendChild(box);
  }

  var tries = 0;
  var loadedKey = "";
  var failedKey = "";
  var loading = false;
  function isValidVKFormat(k) {
    var dot = k.indexOf(".");
    return k.indexOf("vk_") === 0 && dot > 3 && dot < k.length - 1;
  }
  function load() {
    if (loading) return;
    var key = (store.get(KEY) || "").trim();
    if (!key) {
      return;
    }
    if (!isValidVKFormat(key)) {
      failedKey = key;
      return;
    }
    if (key === failedKey) {
      return;
    }
    loading = true;
    var headers = { Authorization: "Bearer " + key };
    fetch("models", { headers: headers })
      .then(function (r) {
        if (r.status === 401 || r.status === 403) {
          failedKey = key;
          return { stop: true };
        }
        if (!r.ok) return { stop: false };
        return r.json().then(function (list) { return { stop: false, list: list }; });
      })
      .then(function (res) {
        loading = false;
        if (!res || res.stop) return;
        var list = res.list;
        if (list && list.data && list.data.length) {
          loadedKey = key;
          failedKey = "";
          mount(list);
        } else if (tries++ < 20) {
          setTimeout(load, 3000);
        }
      })
      .catch(function () {
        loading = false;
        if (tries++ < 20) setTimeout(load, 3000);
      });
  }

  // Watch for VirtualKey updates made inside chat-demo's Settings modal or Console injection.
  setInterval(function () {
    var key = (store.get(KEY) || "").trim();
    if (key && key !== loadedKey && key !== failedKey) {
      tries = 0;
      load();
    }
  }, 2000);

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", load);
  else load();
})();
