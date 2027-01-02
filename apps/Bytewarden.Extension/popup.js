const browser = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);

function sendRuntime(payload) {
  return Promise.resolve(browser.runtime.sendMessage(payload));
}

async function copySecret(text) {
  if (!text) return false;
  const generation = popupGeneration;
  const nativeRes = await sendRuntime({
    type: "bw:native",
    command: "copy_clipboard",
    payload: { text },
    timeoutMs: 2500,
  }).catch(() => null);
  return generation === popupGeneration && !!(nativeRes && nativeRes.ok);
}

let activeTab = null;
let currentState = null;
let searchDebounce = null;
let toastTimer = null;
let toastClearTimer = null;
let kbSelectedIndex = 0;
let popupGeneration = 0;
let stateRevision = 0;
let vaultRequest = 0;
let profilesRequest = 0;
let generatorRequest = 0;
let activePanel = "vault";
let displayedQuery = null;
let canFillPage = false;
let popupApp = null;

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isSafeAutofillUrl(url) {
  if (!url || url.username || url.password) return false;
  return url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHost(url.hostname));
}

function renderPageContext(tab) {
  let url;
  try {
    url = new URL(tab?.url);
  } catch {
    // Browser-internal pages may not expose a URL.
  }
  const web = url?.protocol === "https:" || url?.protocol === "http:";
  const isHttps = url?.protocol === "https:" && !url.username && !url.password;
  const isLoopback = url?.protocol === "http:" && !url.username && !url.password && isLoopbackHost(url.hostname);
  canFillPage = (isHttps || isLoopback) && tab?.id != null;
  // Show the origin only, never credentials, paths, queries or fragments.
  // Host matching does not replace the origin and ticket checks during fill.
  const origin = web ? url.origin : "当前页面不支持填充";
  $("page-host").textContent = origin;
  $("page-host").title = origin;
  $("page-origin").classList.toggle("secure", canFillPage);
  $("page-protocol").textContent = isHttps ? "HTTPS" : isLoopback ? "本地回环" : "不可填充";
  $("fill-scope").textContent = canFillPage ? "仅在当前页面授权填充" : "仅支持在 HTTPS 或本地回环页面填充";
  $("version").textContent = browser.runtime.getManifest?.().version || "";
  $("btn-gen-fill").disabled = !canFillPage;
}

function showPanel(panel) {
  if (activePanel === "generator" && panel !== activePanel) {
    generatorRequest++;
    $("gen-output").textContent = "";
    const genStatus = $("gen-status");
    if (genStatus) genStatus.textContent = "";
  }
  activePanel = panel;
  for (const name of ["vault", "profiles", "generator", "create"]) {
    $("tab-" + name).classList.toggle("hidden", panel !== name);
  }
  for (const btn of document.querySelectorAll(".seg-btn")) {
    const isBackBtn = btn.dataset.tab === "vault";
    const active = !isBackBtn && btn.dataset.tab === panel;
    btn.classList.toggle("active", active);
    removeAttr(btn, "aria-pressed");
    if (active) {
      setAttr(btn, "aria-current", "page");
    } else {
      removeAttr(btn, "aria-current");
    }
  }
  const searchWrap = $("search-wrap");
  if (searchWrap) searchWrap.classList.toggle("hidden", panel !== "vault");
  $("subpage-head").classList.toggle("hidden", panel === "vault");
  $("subpage-title").textContent = {
    profiles: "银行卡与身份", generator: "密码生成器", create: "新增登录项",
  }[panel] || "";
  fitPopupHeight();
}

function fitPopupHeight() {
  if (typeof window === "undefined" || typeof getComputedStyle !== "function") return;
  if (typeof document.querySelector !== "function") return;
  if (!popupApp) popupApp = document.querySelector(".app");
  if (!popupApp || !popupApp.style || typeof popupApp.getBoundingClientRect !== "function") return;
  popupApp.classList.add("is-measuring");
  const styles = getComputedStyle(popupApp);
  const readVar = (name, fallback) =>
    parseFloat(typeof styles.getPropertyValue === "function" ? styles.getPropertyValue(name) : "") || fallback;
  const minHeight = readVar("--popup-min", 300);
  const maxHeight = readVar("--popup-max", 580);
  const naturalHeight = Math.ceil(popupApp.getBoundingClientRect().height);
  popupApp.classList.remove("is-measuring");
  const target = Math.max(minHeight, Math.min(maxHeight, naturalHeight));
  const nextHeight = `${target}px`;
  if (popupApp.style.height !== nextHeight) popupApp.style.height = nextHeight;
}

function setButtonContent(btn, label, iconName, keepLabel = false) {
  if (!iconName || typeof document.createElementNS !== "function") {
    btn.textContent = label;
    return;
  }
  const svgNS = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(svgNS, "svg");
  icon.setAttribute("viewBox", "0 0 16 16");
  icon.setAttribute("aria-hidden", "true");
  icon.setAttribute("focusable", "false");
  icon.classList.add("btn-icon");
  const use = document.createElementNS(svgNS, "use");
  use.setAttribute("href", "#icon-" + iconName);
  icon.appendChild(use);
  const text = document.createElement("span");
  text.className = "btn-text";
  text.textContent = label;
  btn.replaceChildren(icon, text);
  btn.classList.add("has-icon");
  if (keepLabel) btn.classList.add("keep-label");
}

function itemTile(name) {
  const tile = document.createElement("span");
  const label = (name || "").trim();
  let hash = 0;
  for (const ch of label) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  tile.className = "item-tile tile-" + (hash % 6);
  tile.textContent = (label.match(/[\p{L}\p{N}]/u)?.[0] || "B").toUpperCase();
  tile.ariaHidden = "true";
  return tile;
}
let draftPasswordRequest = 0;

function setAttr(el, name, value) {
  if (!el) return;
  if (typeof el.setAttribute === "function") el.setAttribute(name, value);
  else el[name] = value;
}

function removeAttr(el, name) {
  if (!el) return;
  if (typeof el.removeAttribute === "function") el.removeAttribute(name);
  else delete el[name];
}

function setFieldError(inputEl, errorEl, message) {
  if (inputEl) {
    setAttr(inputEl, "aria-invalid", "true");
    if (errorEl && errorEl.id) setAttr(inputEl, "aria-describedby", errorEl.id);
  }
  if (errorEl) {
    errorEl.textContent = message || "";
    errorEl.classList.toggle("hidden", !message);
  }
  fitPopupHeight();
}

function clearFieldError(inputEl, errorEl) {
  if (inputEl) {
    removeAttr(inputEl, "aria-invalid");
    removeAttr(inputEl, "aria-describedby");
  }
  if (errorEl) {
    errorEl.textContent = "";
    errorEl.classList.add("hidden");
  }
}

function clearAllFieldErrors() {
  clearFieldError($("pin-unlock-input"), $("pin-unlock-error"));
  const createErr = $("create-form-error");
  for (const id of ["new-name", "new-username", "new-password", "new-uri"]) {
    clearFieldError($(id), createErr);
  }
}

function clearPrivateView() {
  clearTimeout(searchDebounce);
  clearTimeout(toastTimer);
  clearTimeout(toastClearTimer);
  displayedQuery = null;
  clearAllFieldErrors();
  showPanel("vault");
  for (const id of [
    "search-clear",
    "section-tab-matches",
    "section-results",
    "vault-empty",
    "vault-loading",
    "vault-error",
    "profiles-loading",
    "profiles-error",
    "profiles-empty",
  ]) {
    $(id).classList.add("hidden");
  }
  for (const id of ["list-tab-matches", "list-results", "list-cards", "list-identities"]) {
    $(id).replaceChildren();
  }
  for (const id of ["search-input", "new-name", "new-username", "new-password", "new-uri", "pin-unlock-input"]) {
    $(id).value = "";
  }
  $("new-password").type = "password";
  $("gen-output").textContent = "";
  const genStatus = $("gen-status");
  if (genStatus) genStatus.textContent = "";
  $("toast").textContent = "";
  $("toast").classList.remove("is-visible");
  kbSelectedIndex = 0;
  fitPopupHeight();
}

function syncKeyboardHighlight() {
  const rows = Array.from(
    document.querySelectorAll("#list-tab-matches .vault-row, #list-results .vault-row")
  );
  if (rows.length === 0) {
    kbSelectedIndex = 0;
    return;
  }
  kbSelectedIndex = Math.max(0, Math.min(kbSelectedIndex, rows.length - 1));
  rows.forEach((row, idx) => {
    const active = idx === kbSelectedIndex;
    row.classList.toggle("kb-active", active);
    if (active && typeof row.scrollIntoView === "function") {
      row.scrollIntoView({ block: "nearest" });
    }
  });
}

function showToast(text) {
  const el = $("toast");
  clearTimeout(toastTimer);
  clearTimeout(toastClearTimer);
  el.textContent = text;
  el.classList.add("is-visible");
  toastTimer = setTimeout(() => {
    el.classList.remove("is-visible");
    toastClearTimer = setTimeout(() => {
      el.textContent = "";
    }, 180);
  }, 2200);
}

async function nativeCall(command, payload = {}) {
  const generation = popupGeneration;
  const res = await sendRuntime({
    type: "bw:native",
    command,
    payload,
  }).catch(() => ({ ok: false, message: "桌面端连接已断开" }));
  return generation === popupGeneration ? res : { ok: false, error: "sessionChanged" };
}

function renderState(state, rawError = null) {
  stateRevision++;
  const scopeKeys = ["accountId", "accountEmail", "session", "desktopRunning", "enabled"];
  const scopeChanged = scopeKeys.some(key => currentState?.[key] !== state?.[key]);
  if (scopeChanged) {
    popupGeneration++;
    clearPrivateView();
  }
  currentState = state;
  const viewOffline = $("view-offline");
  const viewLocked = $("view-locked");
  const viewUnlocked = $("view-unlocked");
  const unlockedActions = $("unlocked-actions");
  const sub = $("status-sub");

  viewOffline.classList.add("hidden");
  viewLocked.classList.add("hidden");
  viewUnlocked.classList.add("hidden");
  unlockedActions.classList.add("hidden");

  if (!state || !state.desktopRunning || state.session === "offline") {
    sub.textContent = "桌面端未连接";
    if (rawError && rawError.includes("未检测到")) {
      $("offline-title").textContent = "尚未注册浏览器原生通信";
      $("offline-desc").textContent = rawError;
    } else {
      $("offline-title").textContent = "桌面端尚未运行";
      $("offline-desc").textContent =
        "启动桌面端并解锁保险库后，即可搜索和填充登录项。";
    }
    $("btn-launch-desktop").classList.remove("hidden");
    $("btn-open-desktop-settings").classList.add("hidden");
    viewOffline.classList.remove("hidden");
    fitPopupHeight();
    return;
  }

  if (!state.enabled) {
    sub.textContent = "桌面端已关闭浏览器联动";
    $("offline-title").textContent = "浏览器联动已关闭";
    $("offline-desc").textContent =
      "请在 Bytewarden 桌面端「设置 → 安全与超时 → 浏览器扩展」中开启开关。";
    $("btn-launch-desktop").classList.add("hidden");
    $("btn-open-desktop-settings").classList.remove("hidden");
    viewOffline.classList.remove("hidden");
    fitPopupHeight();
    return;
  }

  if (state.session !== "unlocked") {
    sub.textContent = state.accountEmail || "等待登录或解锁";
    $("locked-title").textContent = state.session === "signedOut" ? "桌面端尚未登录" : "保险库已锁定";
    $("locked-desc").textContent =
      state.session === "signedOut"
        ? "请先在 Bytewarden 桌面端登录账户。"
        : "解锁后即可在当前页面搜索和填充登录项。";
    const showPin = state.session === "locked" && Boolean(state.pinEnabled);
    $("pin-unlock-box").classList.toggle("hidden", !showPin);
    $("btn-hello-unlock").classList.toggle("hidden", !state.helloEnabled);
    viewLocked.classList.remove("hidden");
    if (showPin) {
      setTimeout(() => $("pin-unlock-input").focus(), 40);
    }
    fitPopupHeight();
    return;
  }

  sub.textContent = `${state.accountEmail || "已解锁"} · ${state.itemCount || 0} 项登录`;
  unlockedActions.classList.remove("hidden");
  viewUnlocked.classList.remove("hidden");
  refreshVaultList();
  if (activePanel === "profiles") refreshProfilesList();
  fitPopupHeight();
  if (scopeChanged) setTimeout(() => {
    if (activePanel === "vault" && currentState?.session === "unlocked") $("search-input").focus();
  }, 30);
}

function createVaultRow(item, match = false) {
  const row = document.createElement("div");
  row.className = match ? "vault-row match-row" : "vault-row";
  setAttr(row, "role", "listitem");

  const main = document.createElement("button");
  main.type = "button";
  main.className = "row-main";
  main.title = canFillPage ? "填充到当前网页" : "仅支持在 HTTPS 或本地回环页面填充";
  const title = document.createElement("span");
  title.className = "row-title";
  title.textContent = item.name || "未命名条目";
  const sub = document.createElement("span");
  sub.className = "row-sub";
  sub.textContent = item.username || item.host || "无用户名";
  main.appendChild(title);
  main.appendChild(sub);

  const doFill = async () => {
    if (!canFillPage) return showToast("仅支持在 HTTPS 或本地回环页面填充");
    const res = await browser.runtime.sendMessage({
      type: "bw:fill_item",
      tabId: activeTab.id,
      itemId: item.id,
      tabUrl: activeTab.url || "",
    });
    if (res && res.ok) {
      showToast(res.data && res.data.totpCopied ? "已填充，验证码已复制" : "已自动填充");
      setTimeout(() => window.close(), 350);
    } else {
      showToast((res && res.message) || "填充已取消或失败");
    }
  };
  main.addEventListener("click", doFill);

  const btns = document.createElement("div");
  btns.className = "row-btns";

  const fillBtn = document.createElement("button");
  fillBtn.type = "button";
  fillBtn.className = "fill-pill";
  setButtonContent(fillBtn, match ? "一键填充" : "填充", "fill");
  fillBtn.title = canFillPage ? "一键填充到当前网页" : "仅支持在 HTTPS 或本地回环页面填充";
  fillBtn.ariaLabel = fillBtn.title;
  fillBtn.disabled = !canFillPage;
  fillBtn.addEventListener("click", doFill);

  const copyUserBtn = document.createElement("button");
  copyUserBtn.type = "button";
  copyUserBtn.className = "mini-btn";
  copyUserBtn.title = "复制用户名";
  setButtonContent(copyUserBtn, "复制用户名", "user");
  copyUserBtn.addEventListener("click", async () => {
    const res = await nativeCall("get_credentials", {
      id: item.id,
      tabUrl: (activeTab && activeTab.url) || "",
      action: "copy_username",
    });
    if (res && res.ok && res.data && res.data.username) {
      const copied = await copySecret(res.data.username);
      showToast(copied ? "已复制用户名" : "安全复制失败，请检查桌面端连接");
    } else {
      showToast("该条目没有用户名");
    }
  });

  const copyPassBtn = document.createElement("button");
  copyPassBtn.type = "button";
  copyPassBtn.className = "mini-btn";
  copyPassBtn.title = "复制密码";
  setButtonContent(copyPassBtn, "复制密码", "key");
  copyPassBtn.addEventListener("click", async () => {
    const res = await nativeCall("get_credentials", {
      id: item.id,
      tabUrl: (activeTab && activeTab.url) || "",
      action: "copy_password",
    });
    if (res && res.ok && res.data && res.data.password) {
      const copied = await copySecret(res.data.password);
      showToast(copied ? "已复制密码" : "安全复制失败，请检查桌面端连接");
    } else {
      showToast((res && res.message) || "无可用密码");
    }
  });

  const actionBtns = [fillBtn];
  if (item.hasTotp) {
    const copyTotpBtn = document.createElement("button");
    copyTotpBtn.type = "button";
    copyTotpBtn.className = "mini-btn";
    copyTotpBtn.title = "复制 TOTP 动态验证码";
    copyTotpBtn.ariaLabel = copyTotpBtn.title;
    setButtonContent(copyTotpBtn, "TOTP", "clock", true);
    copyTotpBtn.addEventListener("click", async () => {
      const res = await nativeCall("get_credentials", {
        id: item.id,
        tabUrl: (activeTab && activeTab.url) || "",
        action: "copy_totp",
      });
      if (res && res.ok && res.data && res.data.totp) {
        const copied = await copySecret(res.data.totp);
        showToast(copied ? "已复制验证码" : "安全复制失败，请检查桌面端连接");
      } else {
        showToast((res && res.message) || "该条目未配置 TOTP 验证码");
      }
    });
    actionBtns.push(copyTotpBtn);
  }

  for (const btn of [copyUserBtn, copyPassBtn]) btn.ariaLabel = btn.title;
  actionBtns.push(copyUserBtn, copyPassBtn);
  btns.append(...actionBtns);
  row.append(main, itemTile(title.textContent), btns);
  return row;
}

function createProfileRow(item, kind) {
  const row = document.createElement("div");
  row.className = "vault-row";
  setAttr(row, "role", "listitem");

  const main = document.createElement("button");
  main.type = "button";
  main.className = "row-main";
  main.title = canFillPage ? "填表到当前网页" : "仅支持在 HTTPS 或本地回环页面填充";
  const title = document.createElement("span");
  title.className = "row-title";
  title.textContent = item.name || (kind === "card" ? "未命名银行卡" : "未命名身份");
  const sub = document.createElement("span");
  sub.className = "row-sub";
  sub.textContent = item.subtitle || (kind === "card" ? "点击一键填充支付卡片" : "点击一键填充姓名地址");
  main.append(title, sub);

  const doFill = async () => {
    if (!canFillPage) return showToast("仅支持在 HTTPS 或本地回环页面填充");
    const res = await browser.runtime.sendMessage({
      type: "bw:fill_profile",
      tabId: activeTab.id,
      itemId: item.id,
      tabUrl: activeTab.url || "",
    });
    if (res && res.ok) {
      showToast("已自动填入表单");
      setTimeout(() => window.close(), 350);
    } else {
      showToast((res && res.message) || "填表失败");
    }
  };
  main.addEventListener("click", doFill);

  const btns = document.createElement("div");
  btns.className = "row-btns";
  const fillBtn = document.createElement("button");
  fillBtn.type = "button";
  fillBtn.className = "fill-pill";
  setButtonContent(fillBtn, "填表", "fill");
  fillBtn.title = canFillPage ? "一键填表到当前网页" : "仅支持在 HTTPS 或本地回环页面填充";
  fillBtn.ariaLabel = fillBtn.title;
  fillBtn.disabled = !canFillPage;
  fillBtn.addEventListener("click", doFill);
  btns.appendChild(fillBtn);

  if (kind === "card") {
    const copyNumBtn = document.createElement("button");
    copyNumBtn.type = "button";
    copyNumBtn.className = "mini-btn";
    copyNumBtn.title = "复制卡号";
    copyNumBtn.ariaLabel = copyNumBtn.title;
    setButtonContent(copyNumBtn, "复制卡号", "card");
    copyNumBtn.addEventListener("click", async () => {
      const res = await nativeCall("get_autofill_profile", {
        id: item.id,
        tabUrl: (activeTab && activeTab.url) || "",
      });
      if (res && res.ok && res.data && res.data.fields && res.data.fields.number) {
        const copied = await copySecret(res.data.fields.number);
        showToast(copied ? "已复制银行卡号" : "安全复制失败，请检查桌面端连接");
      } else {
        showToast("无法读取卡号");
      }
    });
    btns.appendChild(copyNumBtn);
  }

  row.append(main, itemTile(title.textContent), btns);
  return row;
}

async function refreshVaultList() {
  if (!currentState || currentState.session !== "unlocked") return;
  const request = ++vaultRequest;
  const generation = popupGeneration;
  const query = $("search-input").value.trim();
  const url = activeTab && activeTab.url ? activeTab.url : "";
  $("vault-error").classList.add("hidden");
  $("vault-empty").classList.add("hidden");
  $("vault-loading").classList.remove("hidden");
  fitPopupHeight();

  const res = await nativeCall("query_logins", { url, query, limit: 35 });
  if (request !== vaultRequest || generation !== popupGeneration ||
      query !== $("search-input").value.trim()) return;
  $("vault-loading").classList.add("hidden");
  if (!res || !res.ok || !res.data) {
    $("list-tab-matches").replaceChildren();
    $("list-results").replaceChildren();
    $("section-tab-matches").classList.add("hidden");
    $("section-results").classList.add("hidden");
    $("vault-empty").classList.add("hidden");
    $("vault-error-msg").textContent = (res && res.message) || "加载登录项失败，请检查桌面端连接后重试";
    $("vault-error").classList.remove("hidden");
    fitPopupHeight();
    return;
  }

  displayedQuery = query;
  const tabMatches = res.data.tabMatches || [];
  const results = res.data.results || [];

  const secMatch = $("section-tab-matches");
  const listMatch = $("list-tab-matches");
  listMatch.replaceChildren();
  if (tabMatches.length > 0 && !query) {
    for (const item of tabMatches) {
      listMatch.appendChild(createVaultRow(item, true));
    }
    secMatch.classList.remove("hidden");
  } else {
    secMatch.classList.add("hidden");
  }

  const secRes = $("section-results");
  const listRes = $("list-results");
  listRes.replaceChildren();
  if (results.length > 0) {
    $("results-label").textContent = query ? `搜索结果 (${results.length})` : "全部登录项";
    for (const item of results) {
      listRes.appendChild(createVaultRow(item));
    }
    secRes.classList.remove("hidden");
  } else {
    secRes.classList.add("hidden");
  }

  const empty = (query !== "" || tabMatches.length === 0) && results.length === 0;
  $("vault-empty").textContent = query
    ? "没有找到匹配的登录项"
    : "当前网站没有匹配项，可搜索名称、用户名或域名。";
  $("vault-empty").classList.toggle("hidden", !empty);
  kbSelectedIndex = 0;
  syncKeyboardHighlight();
  fitPopupHeight();
}

async function refreshProfilesList() {
  if (!currentState || currentState.session !== "unlocked") return;
  const request = ++profilesRequest;
  const generation = popupGeneration;
  $("profiles-error").classList.add("hidden");
  $("profiles-empty").classList.add("hidden");
  $("profiles-loading").classList.remove("hidden");
  fitPopupHeight();

  const res = await nativeCall("query_autofill_profiles", {});
  if (request !== profilesRequest || generation !== popupGeneration) return;
  $("profiles-loading").classList.add("hidden");
  if (!res || !res.ok || !res.data) {
    $("list-cards").replaceChildren();
    $("list-identities").replaceChildren();
    $("section-cards").classList.add("hidden");
    $("section-identities").classList.add("hidden");
    $("profiles-empty").classList.add("hidden");
    $("profiles-error-msg").textContent = (res && res.message) || "加载银行卡与身份失败，请重试";
    $("profiles-error").classList.remove("hidden");
    fitPopupHeight();
    return;
  }
  const cards = res.data.cards || [];
  const identities = res.data.identities || [];

  const listCards = $("list-cards");
  listCards.replaceChildren();
  for (const c of cards) listCards.appendChild(createProfileRow(c, "card"));
  $("section-cards").classList.toggle("hidden", cards.length === 0);

  const listIds = $("list-identities");
  listIds.replaceChildren();
  for (const idItem of identities) listIds.appendChild(createProfileRow(idItem, "identity"));
  $("section-identities").classList.toggle("hidden", identities.length === 0);

  $("profiles-empty").classList.toggle("hidden", cards.length + identities.length > 0);
  fitPopupHeight();
}

function requestGeneratedPassword() {
  return nativeCall("generate_password", {
    passphrase: $("gen-passphrase").checked,
    length: Number($("gen-length").value),
    uppercase: $("gen-upper").checked,
    lowercase: $("gen-lower").checked,
    numbers: $("gen-num").checked,
    symbols: $("gen-sym").checked,
    words: Number($("gen-words").value),
    separator: "-",
    capitalize: true,
    includeNumber: true,
  });
}

async function refreshGeneratedPassword() {
  const request = ++generatorRequest;
  const generation = popupGeneration;
  $("gen-output").textContent = "";
  const genStatus = $("gen-status");
  if (genStatus) genStatus.textContent = "";
  fitPopupHeight();
  const res = await requestGeneratedPassword();
  if (request !== generatorRequest || generation !== popupGeneration) return "";
  if (res && res.ok && res.data && res.data.value) {
    $("gen-output").textContent = res.data.value;
    if (genStatus) {
      genStatus.textContent = $("gen-passphrase").checked ? "已生成新助记词短语" : "已生成新密码";
    }
    fitPopupHeight();
    return res.data.value;
  }
  showToast((res && res.message) || "生成密码失败，请检查桌面端连接");
  return "";
}

async function prefillCreateTab() {
  if (!activeTab) return;
  if (!$("new-uri").value && activeTab.url && activeTab.url.startsWith("http")) {
    $("new-uri").value = activeTab.url;
  }
  if (!$("new-name").value && activeTab.title) {
    $("new-name").value = activeTab.title.split(" - ")[0].trim();
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  activeTab = tab || null;
  renderPageContext(activeTab);

  const autoCopyTotpToggle = $("pref-auto-copy-totp");
  if (autoCopyTotpToggle) {
    if (browser.storage?.local?.get) {
      Promise.resolve(browser.storage.local.get("autoCopyTotp"))
        .then((prefs) => {
          autoCopyTotpToggle.checked = Boolean(prefs && prefs.autoCopyTotp === true);
        })
        .catch(() => {});
    }
    autoCopyTotpToggle.addEventListener("change", async () => {
      const enabled = Boolean(autoCopyTotpToggle.checked);
      if (browser.storage?.local?.set) {
        await Promise.resolve(browser.storage.local.set({ autoCopyTotp: enabled })).catch(() => {});
      }
      showToast(enabled ? "已开启填充时自动复制 TOTP" : "已关闭填充时自动复制 TOTP");
    });
  }

  function navigate(panel) {
    showPanel(panel);
    if (panel === "profiles") refreshProfilesList();
    if (panel === "generator") refreshGeneratedPassword();
    if (panel === "create") prefillCreateTab();
    if (panel === "vault") {
      $("search-input")?.focus?.();
    } else {
      $("subpage-title")?.focus?.();
    }
  }
  for (const btn of document.querySelectorAll(".seg-btn")) {
    btn.addEventListener("click", () => {
      navigate(activePanel === btn.dataset.tab ? "vault" : btn.dataset.tab);
    });
  }
  $("btn-retry-vault").addEventListener("click", refreshVaultList);
  $("btn-retry-profiles").addEventListener("click", refreshProfilesList);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !e.isComposing && activePanel !== "vault") {
      e.preventDefault();
      navigate("vault");
    }
  });

  // Search box (1-click instant clear)
  const searchInput = $("search-input");
  const clearBtn = $("search-clear");
  searchInput.addEventListener("input", () => {
    clearBtn.classList.toggle("hidden", searchInput.value.length === 0);
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(refreshVaultList, 90);
  });
  searchInput.addEventListener("compositionend", () => {
    if (displayedQuery === searchInput.value.trim()) {
      syncKeyboardHighlight();
    }
  });
  searchInput.addEventListener("keydown", (e) => {
    if (e.isComposing) return;
    if (displayedQuery !== searchInput.value.trim()) return;
    const rows = Array.from(
      document.querySelectorAll("#list-tab-matches .vault-row, #list-results .vault-row")
    );
    if (rows.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      kbSelectedIndex = (kbSelectedIndex + 1) % rows.length;
      syncKeyboardHighlight();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      kbSelectedIndex = (kbSelectedIndex - 1 + rows.length) % rows.length;
      syncKeyboardHighlight();
    } else if (e.key === "Enter") {
      e.preventDefault();
      const target = rows[kbSelectedIndex];
      const mainArea = target && target.querySelector(".row-main");
      if (mainArea) mainArea.click();
    }
  });
  clearBtn.addEventListener("click", (e) => {
    e.preventDefault();
    searchInput.value = "";
    clearBtn.classList.add("hidden");
    searchInput?.focus?.();
    refreshVaultList();
  });

  // Topbar & Auth buttons
  $("btn-launch-desktop").addEventListener("click", async () => {
    const btn = $("btn-launch-desktop");
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "正在启动…";
    try {
      const res = await nativeCall("launch_desktop");
      if (res && res.ok && res.data) {
        renderState(res.data);
      } else if (!res || !res.ok) {
        showToast((res && res.message) || "无法启动 Bytewarden 桌面端");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "启动 Bytewarden 桌面端";
    }
  });

  $("btn-open-desktop-settings").addEventListener("click", async () => {
    const btn = $("btn-open-desktop-settings");
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "正在打开…";
    try {
      const res = await nativeCall("focus_desktop");
      if (res && res.ok) {
        window?.close?.();
      } else {
        showToast((res && res.message) || "无法切换到 Bytewarden 桌面端");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "打开 Bytewarden 桌面端";
    }
  });

  const submitPinUnlock = async () => {
    const pinInput = $("pin-unlock-input");
    const pinErr = $("pin-unlock-error");
    const pinBtn = $("btn-pin-unlock");
    if (pinBtn.disabled) return;
    const pin = pinInput.value.trim();
    if (!pin) {
      setFieldError(pinInput, pinErr, "请输入本地 PIN 码");
      pinInput?.focus?.();
      return;
    }
    clearFieldError(pinInput, pinErr);
    pinInput.value = "";
    pinBtn.disabled = true;
    pinBtn.textContent = "验证中…";
    try {
      const res = await nativeCall("unlock_pin", { pin });
      if (res && res.ok && res.data) {
        renderState(res.data);
      } else {
        const msg = (res && res.message) || "PIN 码错误";
        setFieldError(pinInput, pinErr, msg);
        showToast(msg);
        const refreshed = await browser.runtime.sendMessage({ type: "bw:get_state" }).catch(() => null);
        if (refreshed && refreshed.state) renderState(refreshed.state);
      }
    } finally {
      pinBtn.disabled = false;
      pinBtn.textContent = "PIN 解锁";
    }
  };
  $("btn-pin-unlock").addEventListener("click", submitPinUnlock);
  $("pin-unlock-input").addEventListener("input", () => {
    clearFieldError($("pin-unlock-input"), $("pin-unlock-error"));
  });
  $("pin-unlock-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submitPinUnlock();
    }
  });

  $("btn-hello-unlock").addEventListener("click", async () => {
    const btn = $("btn-hello-unlock");
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "请在系统生物识别弹窗验证…";
    try {
      const res = await nativeCall("unlock_hello");
      if (res && res.ok && res.data) {
        renderState(res.data);
      } else if (!res || !res.ok) {
        showToast((res && res.message) || "生物识别解锁已取消或失败");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "系统生物识别 / Hello 解锁";
    }
  });

  $("btn-open-desktop-unlock").addEventListener("click", async () => {
    const btn = $("btn-open-desktop-unlock");
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await nativeCall("focus_desktop");
      if (res && res.ok) {
        window?.close?.();
      } else {
        showToast((res && res.message) || "无法切换到 Bytewarden 桌面端");
      }
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-lock").addEventListener("click", async () => {
    const btn = $("btn-lock");
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await nativeCall("lock_vault");
      if (!res || !res.ok) {
        showToast((res && res.message) || "锁定保险库失败，请检查桌面端连接");
      }
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-sync").addEventListener("click", async () => {
    const btn = $("btn-sync");
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await nativeCall("sync_vault");
      if (res && res.ok) {
        showToast("已在桌面端触发同步");
      } else {
        showToast((res && res.message) || "同步失败，请检查桌面端连接");
      }
    } finally {
      btn.disabled = false;
    }
  });

  // Generator controls
  $("gen-passphrase").addEventListener("change", () => {
    const phrase = $("gen-passphrase").checked;
    $("gen-pw-controls").classList.toggle("hidden", phrase);
    $("gen-phrase-controls").classList.toggle("hidden", !phrase);
    refreshGeneratedPassword();
  });
  $("gen-length").addEventListener("input", () => {
    $("gen-len-val").textContent = $("gen-length").value;
    refreshGeneratedPassword();
  });
  $("gen-words").addEventListener("input", () => {
    $("gen-words-val").textContent = $("gen-words").value;
    refreshGeneratedPassword();
  });
  for (const id of ["gen-upper", "gen-lower", "gen-num", "gen-sym"]) {
    $(id).addEventListener("change", refreshGeneratedPassword);
  }
  $("btn-gen-refresh").addEventListener("click", refreshGeneratedPassword);
  $("btn-gen-copy").addEventListener("click", async () => {
    const text = $("gen-output").textContent;
    if (text) {
      const copied = await copySecret(text);
      showToast(copied ? "密码已复制" : "安全复制失败，请检查桌面端连接");
    }
  });
  $("btn-gen-fill").addEventListener("click", async () => {
    const generation = popupGeneration;
    const text = $("gen-output").textContent;
    if (activeTab && activeTab.id != null && text) {
      let target;
      try { target = new URL(activeTab.url); } catch { return; }
      if (!isSafeAutofillUrl(target)) return showToast("仅支持在 HTTPS 或本地回环页面填充");
      const ready = await browser.tabs.sendMessage(activeTab.id, {
        type: "bw:prepare_fill", expectedOrigin: target.origin, expectedUrl: target.href,
      }, { frameId: 0 }).catch(() => null);
      if (generation !== popupGeneration) return;
      if (!ready?.ok || !ready.ticket) return showToast("目标页面已变更或无法填充");
      const filled = await browser.tabs
        .sendMessage(activeTab.id, {
          type: "bw:fill_generated_password", password: text, expectedOrigin: target.origin, ticket: ready.ticket,
        }, { frameId: 0 })
        .catch(() => null);
      if (generation !== popupGeneration) return;
      if (!filled || !filled.ok) {
        showToast(filled?.error === "noPasswordField"
          ? "请先点选网页中的密码框，再点击填入"
          : "目标页面已变更或无法填充");
        return;
      }
      showToast("已填入当前输入框");
    }
  });

  // Create new login controls
  for (const id of ["new-name", "new-username", "new-password", "new-uri"]) {
    $(id).addEventListener("input", () => {
      if (id === "new-password") draftPasswordRequest++;
      clearFieldError($(id), $("create-form-error"));
    });
  }
  $("btn-new-gen").addEventListener("click", async () => {
    const request = ++draftPasswordRequest;
    const generation = popupGeneration;
    const res = await requestGeneratedPassword();
    if (request !== draftPasswordRequest || generation !== popupGeneration) return;
    if (res?.ok && res.data?.value) {
      // Keep the draft masked and independent from the generator tab's output.
      $("new-password").value = res.data.value;
      clearFieldError($("new-password"), $("create-form-error"));
      showToast("已生成强密码");
    } else {
      showToast("未能生成密码，请检查桌面端连接后重试");
    }
  });
  $("btn-read-form").addEventListener("click", async () => {
    const request = ++draftPasswordRequest;
    if (!activeTab || activeTab.id == null) return;
    const generation = popupGeneration;
    const snap = await browser.tabs
      .sendMessage(activeTab.id, { type: "bw:inspect_page_form" }, { frameId: 0 })
      .catch(() => null);
    if (request !== draftPasswordRequest || generation !== popupGeneration) return;
    if (snap) {
      if (snap.username) $("new-username").value = snap.username;
      if (snap.password) $("new-password").value = snap.password;
      if (snap.url) $("new-uri").value = snap.url;
      if (snap.title && !$("new-name").value) $("new-name").value = snap.title.split(" - ")[0];
      clearAllFieldErrors();
      showToast("已读取网页表单内容");
    } else {
      showToast("当前页面无可读取表单");
    }
  });
  $("btn-save-login").addEventListener("click", async () => {
    const saveBtn = $("btn-save-login");
    if (saveBtn.disabled) return;
    draftPasswordRequest++;
    const createErr = $("create-form-error");
    const nameInput = $("new-name");
    const usernameInput = $("new-username");
    const passwordInput = $("new-password");
    const uriInput = $("new-uri");
    clearAllFieldErrors();

    const payload = {
      name: nameInput.value.trim(),
      username: usernameInput.value.trim(),
      password: passwordInput.value,
      uri: uriInput.value.trim(),
    };
    if (!payload.name) {
      setFieldError(nameInput, createErr, "请输入登录项名称");
      nameInput?.focus?.();
      return;
    }
    if (!payload.username && !payload.password) {
      setFieldError(passwordInput, createErr, "请至少填写用户名或密码");
      passwordInput?.focus?.();
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = "正在保存…";
    try {
      const res = await nativeCall("create_login", payload);
      if (res && res.ok) {
        nameInput.value = "";
        usernameInput.value = "";
        passwordInput.value = "";
        uriInput.value = "";
        passwordInput.type = "password";
        clearAllFieldErrors();
        showToast("已保存到桌面端保险库");
        navigate("vault");
        refreshVaultList();
      } else {
        const msg = (res && res.message) || "保存失败，请检查桌面端后重试";
        setFieldError(nameInput, createErr, msg);
        showToast(msg);
      }
    } finally {
      saveBtn.disabled = false;
      saveBtn.textContent = "保存到保险库";
    }
  });

  browser.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "bw:state_changed" && msg.state) {
      renderState(msg.state);
    }
  });

  const revision = stateRevision;
  const init = await browser.runtime.sendMessage({ type: "bw:get_state" }).catch(() => null);
  if (revision !== stateRevision) return;
  if (init && init.state) {
    renderState(init.state, init.rawError);
  } else {
    renderState({ desktopRunning: false, session: "offline" });
  }
});
