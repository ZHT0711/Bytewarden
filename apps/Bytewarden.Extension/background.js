// Bytewarden WebExtension (Firefox & Chromium MV3) — Zero-Vault-Storage Native Messaging Coordinator.
// Holds zero vault ciphertext or encryption keys in the browser process; all crypto
// and secret storage stay inside the native Rust Bytewarden Desktop process.

const browser = globalThis.browser ?? globalThis.chrome;
const HOST_NAME = "com.bytewarden.desktop";
const MISSING_HOST_HINT =
  "未检测到 Bytewarden 原生通信清单，请在桌面端「设置 → 安全与超时 → 浏览器扩展」中点击一键注册";

let nativePort = null;
let reconnectTimer = null;
let nextRequestId = 1;
const pendingRequests = new Map();

// Ephemeral 45-second pending login capture per tab (auto-purged on timer or vault lock).
const pendingSaveByTab = new Map();
// Lightweight 20-second host->count cache to avoid redundant IPC on rapid tab switches.
const hostMatchCountCache = new Map();
const BADGE_CACHE_TTL_MS = 20000;

function extractHostFast(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return u.protocol === "http:" || u.protocol === "https:" ? u.hostname.toLowerCase() : "";
  } catch {
    return "";
  }
}

let bridgeGeneration = 0;
let bridgeState = {
  desktopRunning: false,
  enabled: true,
  session: "offline", // "offline" | "signedOut" | "locked" | "unlocked"
  accountEmail: null,
  accountId: null,
  helloEnabled: false,
  pinEnabled: false,
  biometricGate: false,
  itemCount: 0,
};

function clearPendingSaveForTab(tabId) {
  const entry = pendingSaveByTab.get(tabId);
  if (entry) {
    clearTimeout(entry.timer);
    entry.password = "";
    pendingSaveByTab.delete(tabId);
  }
}

function clearAllPendingSaves() {
  for (const [tabId] of pendingSaveByTab) {
    clearPendingSaveForTab(tabId);
  }
}

function ensurePort() {
  if (nativePort) return nativePort;
  try {
    const port = browser.runtime.connectNative(HOST_NAME);
    nativePort = port;

    port.onMessage.addListener((msg) => {
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "event" && msg.event === "state_changed" && msg.data) {
        applyBridgeState(msg.data);
        return;
      }
      if (typeof msg.id === "number" && pendingRequests.has(msg.id)) {
        const entry = pendingRequests.get(msg.id);
        pendingRequests.delete(msg.id);
        clearTimeout(entry.timer);
        entry.resolve(msg);
      }
    });

    port.onDisconnect.addListener(() => {
      const lastErr =
        (port.error && (port.error.message || port.error)) ||
        (browser.runtime && browser.runtime.lastError && browser.runtime.lastError.message) ||
        "";
      const rawText = String(lastErr || "");
      const friendlyMessage = /not found|forbidden|no such native application|未检测到/i.test(rawText)
        ? MISSING_HOST_HINT
        : rawText || "原生通信连接已断开";
      nativePort = null;
      for (const [, entry] of pendingRequests) {
        clearTimeout(entry.timer);
        entry.resolve({
          ok: false,
          error: "disconnected",
          message: friendlyMessage,
        });
      }
      pendingRequests.clear();
      applyBridgeState({
        desktopRunning: false,
        enabled: true,
        session: "offline",
        accountEmail: null,
        helloEnabled: false,
        pinEnabled: false,
        biometricGate: false,
        itemCount: 0,
      });
      scheduleReconnect();
    });

    const generation = bridgeGeneration;
    sendNative("get_status", {}, 3000).then((res) => {
      if (generation === bridgeGeneration && nativePort === port && res && res.ok && res.data) {
        applyBridgeState(res.data);
      }
    });
  } catch {
    nativePort = null;
    scheduleReconnect();
  }
  return nativePort;
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    ensurePort();
  }, 3500);
}

function sendNative(type, payload = {}, timeoutMs = 45000) {
  const port = ensurePort();
  if (!port) {
    return Promise.resolve({
      ok: false,
      error: "hostUnavailable",
      message: MISSING_HOST_HINT,
    });
  }
  const id = nextRequestId++;
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      resolve({ ok: false, error: "timeout", message: "等待桌面端响应超时" });
    }, timeoutMs);
    pendingRequests.set(id, { resolve, timer });
    try {
      port.postMessage({ id, type, payload });
    } catch (err) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      resolve({ ok: false, error: "sendFailed", message: String(err) });
    }
  });
}

function bridgeScopeIsCurrent(generation, requiresUnlocked = true) {
  return generation === bridgeGeneration && bridgeState.enabled && bridgeState.desktopRunning &&
    (!requiresUnlocked || bridgeState.session === "unlocked");
}

function applyBridgeState(next) {
  const prevSession = bridgeState.session;
  const prevEmail = bridgeState.accountEmail;
  const prevAccountId = bridgeState.accountId;
  const prevEnabled = bridgeState.enabled;
  const prevRunning = bridgeState.desktopRunning;
  bridgeState = { ...bridgeState, ...next };
  const scopeChanged = prevSession !== bridgeState.session || prevEmail !== bridgeState.accountEmail ||
    prevAccountId !== bridgeState.accountId || prevEnabled !== bridgeState.enabled ||
    prevRunning !== bridgeState.desktopRunning;
  if (scopeChanged) bridgeGeneration++;
  hostMatchCountCache.clear();
  updateBadgeForActiveTab();

  Promise.resolve(
    browser.runtime.sendMessage({ type: "bw:state_changed", state: bridgeState })
  ).catch(() => {});

  if (prevSession === "unlocked" && scopeChanged) {
    clearAllPendingSaves();
    broadcastToTabs({ type: "bw:vault_locked" });
  }
}

async function broadcastToTabs(message) {
  try {
    const tabs = await browser.tabs.query({});
    for (const tab of tabs) {
      if (tab.id != null) {
        browser.tabs.sendMessage(tab.id, message).catch(() => {});
      }
    }
  } catch {}
}

async function updateBadgeForActiveTab() {
  const generation = bridgeGeneration;
  try {
    if (!bridgeState.desktopRunning || bridgeState.session === "offline") {
      await browser.action.setBadgeText({ text: "" });
      return;
    }
    if (bridgeState.session !== "unlocked") {
      await browser.action.setBadgeBackgroundColor({ color: "#6B7280" });
      if (browser.action.setBadgeTextColor) {
        await browser.action.setBadgeTextColor({ color: "#FFFFFF" });
      }
      await browser.action.setBadgeText({ text: "锁" });
      return;
    }
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (!bridgeScopeIsCurrent(generation)) return;
    const url = tab && tab.url ? tab.url : "";
    const host = extractHostFast(url);
    if (!host) {
      await browser.action.setBadgeText({ text: "" });
      return;
    }
    const now = Date.now();
    let count = 0;
    const cached = hostMatchCountCache.get(host);
    if (cached && now - cached.ts < BADGE_CACHE_TTL_MS) {
      count = cached.count;
    } else {
      const res = await sendNative("query_logins", { url, query: "", limit: 20 }, 2500);
      if (!bridgeScopeIsCurrent(generation)) return;
      count =
        res && res.ok && res.data && Array.isArray(res.data.tabMatches)
          ? res.data.tabMatches.length
          : 0;
      if (hostMatchCountCache.size >= 64) {
        for (const [k, v] of hostMatchCountCache) {
          if (now - v.ts >= BADGE_CACHE_TTL_MS) hostMatchCountCache.delete(k);
        }
        if (hostMatchCountCache.size >= 64) hostMatchCountCache.clear();
      }
      hostMatchCountCache.set(host, { count, ts: now });
    }
    if (count > 0) {
      await browser.action.setBadgeBackgroundColor({ color: "#7C3AED" });
      if (browser.action.setBadgeTextColor) {
        await browser.action.setBadgeTextColor({ color: "#FFFFFF" });
      }
      await browser.action.setBadgeText({ text: count > 9 ? "9+" : String(count) });
    } else {
      await browser.action.setBadgeText({ text: "" });
    }
  } catch {}
}

function webOrigin(rawUrl) {
  try {
    const url = new URL(rawUrl);
    return url.protocol === "https:" || url.protocol === "http:" ? url.origin : "";
  } catch {
    return "";
  }
}

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isSafeAutofillUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (url.username || url.password) return false;
    return url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHost(url.hostname));
  } catch {
    return false;
  }
}

async function isAutoCopyTotpEnabled() {
  try {
    if (!browser.storage?.local?.get) return false;
    const prefs = await Promise.resolve(browser.storage.local.get("autoCopyTotp"));
    return Boolean(prefs && prefs.autoCopyTotp === true);
  } catch {
    return false;
  }
}

async function copySecretInBackground(secret, generation = bridgeGeneration) {
  if (!secret || !bridgeScopeIsCurrent(generation)) return false;
  const nativeCopy = await sendNative("copy_clipboard", { text: secret }, 2500).catch(() => null);
  return bridgeScopeIsCurrent(generation) && !!(nativeCopy && nativeCopy.ok);
}

async function prepareFill(tabId, frameId, expectedUrl) {
  const expectedOrigin = webOrigin(expectedUrl);
  if (!expectedOrigin || !isSafeAutofillUrl(expectedUrl)) return null;
  const opts = { frameId: Number.isInteger(frameId) && frameId >= 0 ? frameId : 0 };
  const ready = await browser.tabs.sendMessage(tabId, {
    type: "bw:prepare_fill", expectedOrigin, expectedUrl,
  }, opts).catch(() => null);
  return ready?.ok && typeof ready.ticket === "string" && ready.ticket
    ? { expectedOrigin, opts, ticket: ready.ticket } : null;
}

async function fillCredentialsInTab(tabId, frameId, itemId, tabUrl, prepared, helloTicket) {
  const generation = bridgeGeneration;
  const target = prepared || await prepareFill(tabId, frameId, tabUrl);
  if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
  if (!target) {
    return { ok: false, message: "请在原 HTTPS 或本地回环页面及同源框架中重新发起填充" };
  }
  const { expectedOrigin, opts, ticket } = target;
  const res = await sendNative("get_credentials", {
    id: itemId,
    tabUrl: tabUrl || "",
    action: "fill", helloTicket,
  });
  if (!res || !res.ok || !res.data) {
    return res || { ok: false, message: "获取凭据失败" };
  }
  if (!bridgeScopeIsCurrent(generation)) {
    return { ok: false, error: "sessionChanged" };
  }
  const { username, password, totp } = res.data;
  const filled = await Promise.resolve(
    browser.tabs.sendMessage(
      tabId,
      {
        type: "bw:perform_fill",
        expectedOrigin, ticket,
        username: username || "",
        password: password || "",
        totp: totp || "",
      },
      opts
    )
  ).catch(() => null);
  if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
  if (!filled || !filled.ok) return { ok: false, message: "目标页面已变更或无法填充" };

  let totpCopied = false;
  if (totp && await isAutoCopyTotpEnabled()) {
    if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
    totpCopied = await copySecretInBackground(totp, generation);
    if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
  }

  return { ok: true, data: { totpCopied } };
}

async function fillProfileInTab(tabId, frameId, itemId, tabUrl) {
  const generation = bridgeGeneration;
  const target = await prepareFill(tabId, frameId, tabUrl);
  if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
  if (!target) {
    return { ok: false, message: "请在原 HTTPS 或本地回环页面及同源框架中重新发起填充" };
  }
  const { expectedOrigin, opts, ticket } = target;
  const res = await sendNative("get_autofill_profile", {
    id: itemId,
    tabUrl: tabUrl || "",
  });
  if (!res || !res.ok || !res.data) {
    return res || { ok: false, message: "获取填表信息失败" };
  }
  if (!bridgeScopeIsCurrent(generation)) {
    return { ok: false, error: "sessionChanged" };
  }
  const filled = await browser.tabs
    .sendMessage(
      tabId,
      {
        type: "bw:perform_profile_fill",
        expectedOrigin, ticket,
        kind: res.data.kind,
        fields: res.data.fields || {},
      },
      opts
    )
    .catch(() => null);
  if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged" };
  return filled && filled.ok
    ? { ok: true }
    : { ok: false, message: "目标页面已变更或无法填充" };
}

function setupContextMenus() {
  browser.contextMenus
    .removeAll()
    .then(() => {
      browser.contextMenus.create({
        id: "bw-fill-best",
        title: "使用 Bytewarden 自动填充登录信息",
        contexts: ["editable", "page"],
      });
      browser.contextMenus.create({
        id: "bw-generate-fill",
        title: "生成强密码并填充到当前密码框",
        contexts: ["editable"],
      });
      browser.contextMenus.create({
        id: "bw-lock-now",
        title: "立即锁定 Bytewarden 保险库",
        contexts: ["action", "page"],
      });
    })
    .catch(() => {});
}

let errorBadgeTimer = null;

async function showErrorBadge() {
  const generation = bridgeGeneration;
  try {
    clearTimeout(errorBadgeTimer);
    if (browser.action && browser.action.setBadgeBackgroundColor) {
      await browser.action.setBadgeBackgroundColor({ color: "#DC2626" });
    }
    if (browser.action && browser.action.setBadgeTextColor) {
      await browser.action.setBadgeTextColor({ color: "#FFFFFF" });
    }
    if (browser.action && browser.action.setBadgeText) {
      await browser.action.setBadgeText({ text: "!" });
    }
    errorBadgeTimer = setTimeout(() => {
      errorBadgeTimer = null;
      if (generation === bridgeGeneration) {
        updateBadgeForActiveTab();
      }
    }, 3000);
  } catch {}
}

async function notifyTabError(tabId, frameId, message) {
  const text = message || "Bytewarden 操作失败";
  if (tabId != null) {
    const opts = { frameId: Number.isInteger(frameId) && frameId >= 0 ? frameId : 0 };
    const delivered = await Promise.resolve(
      browser.tabs.sendMessage(tabId, { type: "bw:show_toast", message: text, isError: true }, opts)
    ).catch(() => null);
    if (delivered && delivered.ok) return;
    if (opts.frameId !== 0) {
      const topDelivered = await Promise.resolve(
        browser.tabs.sendMessage(tabId, { type: "bw:show_toast", message: text, isError: true }, { frameId: 0 })
      ).catch(() => null);
      if (topDelivered && topDelivered.ok) return;
    }
  }
  await showErrorBadge();
}

browser.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab || tab.id == null) return;
  if (info.menuItemId === "bw-lock-now") {
    const res = await sendNative("lock_vault", {});
    if (!res || !res.ok) {
      await notifyTabError(tab.id, 0, (res && res.message) || "锁定保险库失败，请检查桌面端连接");
    }
    return;
  }
  if (info.menuItemId === "bw-generate-fill") {
    const generation = bridgeGeneration;
    const target = await prepareFill(tab.id, info.frameId, info.frameUrl || tab.url || "");
    if (!target) {
      await notifyTabError(tab.id, info.frameId, "仅支持在 HTTPS 或本地回环页面及同源框架中填入密码");
      return;
    }
    if (!bridgeScopeIsCurrent(generation, false)) {
      await notifyTabError(
        tab.id,
        info.frameId,
        bridgeState.enabled === false ? "桌面端已关闭浏览器联动，请在桌面端设置中开启" : "Bytewarden 桌面端尚未运行"
      );
      return;
    }
    const { expectedOrigin, ticket, opts } = target;
    const gen = await sendNative("generate_password", {
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    if (!bridgeScopeIsCurrent(generation, false)) return;
    if (!gen || !gen.ok || !gen.data || !gen.data.value) {
      await notifyTabError(tab.id, info.frameId, (gen && gen.message) || "生成密码失败，请检查桌面端连接");
      return;
    }
    const filled = await Promise.resolve(
      browser.tabs.sendMessage(
        tab.id,
        { type: "bw:fill_generated_password", password: gen.data.value, expectedOrigin, ticket },
        opts
      )
    ).catch(() => null);
    if (!filled || !filled.ok) {
      await notifyTabError(
        tab.id,
        info.frameId,
        filled && filled.error === "noPasswordField"
          ? "请先点选网页中的密码框，再生成密码"
          : "目标页面已变更或无法填入密码"
      );
    }
    return;
  }
  if (info.menuItemId === "bw-fill-best") {
    await quickFill(tab.id, info.frameId, info.frameUrl || tab.url || "");
  }
});

async function quickFill(tabId, frameId, url) {
  let generation = bridgeGeneration;
  const target = await prepareFill(tabId, frameId, url);
  if (!target) {
    await notifyTabError(tabId, frameId, "仅支持在 HTTPS 或本地回环页面及同源框架中自动填充");
    return;
  }
  if (!bridgeScopeIsCurrent(generation, false)) {
    await notifyTabError(
      tabId,
      frameId,
      bridgeState.enabled === false ? "桌面端已关闭浏览器联动，请在桌面端设置中开启" : "Bytewarden 桌面端尚未运行"
    );
    return;
  }
  if (bridgeState.session !== "unlocked") {
    const account = bridgeState.accountId;
    if (bridgeState.session !== "locked" || !bridgeState.helloEnabled || !account) {
      const focused = await sendNative("focus_desktop", {});
      if (!focused || !focused.ok) {
        await notifyTabError(tabId, frameId, (focused && focused.message) || "请先在桌面端解锁 Bytewarden");
      }
      return;
    }
    const result = await sendNative("unlock_hello", { fillUrl: url });
    if (!result?.ok || result.data?.accountId !== account || result.data.session !== "unlocked") {
      await notifyTabError(tabId, frameId, (result && result.message) || "生物识别解锁已取消或失败");
      return;
    }
    // The desktop can broadcast the unlock before its RPC response. Allow only that transition.
    const { helloTicket, fillItem, ...status } = result.data;
    if (generation === bridgeGeneration) applyBridgeState(status);
    if (!bridgeScopeIsCurrent(generation + 1) || bridgeState.accountId !== account) return;
    generation = bridgeGeneration;
    if (helloTicket && fillItem) {
      const filled = await fillCredentialsInTab(tabId, frameId, fillItem, url, target, helloTicket);
      if (!filled || !filled.ok) {
        await notifyTabError(tabId, frameId, (filled && filled.message) || "自动填充失败");
      }
      return;
    }
  }
  const list = await sendNative("query_logins", { url, query: "", limit: 5 });
  if (!bridgeScopeIsCurrent(generation)) return;
  if (!list?.ok) {
    await notifyTabError(tabId, frameId, (list && list.message) || "查询匹配登录项失败");
    return;
  }
  const matches = list.data?.tabMatches || [];
  if (matches.length === 1) {
    const filled = await fillCredentialsInTab(tabId, frameId, matches[0].id, url, target);
    if (!filled || !filled.ok) {
      await notifyTabError(tabId, frameId, (filled && filled.message) || "自动填充失败");
    }
  } else if (matches.length > 1) {
    const chosen = await browser.tabs.sendMessage(tabId, { type: "bw:choose_login", expectedOrigin: target.expectedOrigin,
      ticket: target.ticket }, target.opts).catch(() => null);
    if (!chosen || !chosen.ok) {
      await notifyTabError(tabId, frameId, "当前页面未找到可填充的登录输入框");
    }
  } else {
    const focused = await sendNative("focus_desktop", {});
    if (!focused || !focused.ok) {
      await notifyTabError(tabId, frameId, "当前网站暂无匹配的登录项");
    }
  }
}

browser.commands.onCommand.addListener(async (command) => {
  if (command !== "autofill-active") return;
  const generation = bridgeGeneration;
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (generation !== bridgeGeneration || !tab || tab.id == null || !tab.url) return;
  await quickFill(tab.id, 0, tab.url);
});

browser.tabs.onActivated.addListener(() => {
  updateBadgeForActiveTab();
});

browser.tabs.onRemoved.addListener((tabId) => {
  clearPendingSaveForTab(tabId);
});

function showPendingSaveBanner(tabId) {
  const entry = pendingSaveByTab.get(tabId);
  if (!entry || !bridgeScopeIsCurrent(entry.generation)) return;
  browser.tabs.sendMessage(tabId, {
    type: "bw:show_save_banner",
    username: entry.username,
    host: entry.suggestedName,
    mode: entry.mode || "create",
    expectedOrigin: webOrigin(entry.url),
  }, { frameId: entry.frameId }).catch(() => {});
}

browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete") {
    if (tab && tab.active) {
      updateBadgeForActiveTab();
    }
    showPendingSaveBanner(tabId);
  }
});

function handleRuntimeMessage(msg, sender) {
  if (!msg || typeof msg !== "object") return undefined;
  if (!sender || sender.id !== browser.runtime.id) {
    return Promise.resolve({ ok: false, error: "untrustedSender" });
  }
  const privileged = !sender.tab && sender.url === browser.runtime.getURL("popup.html");
  const sourceUrl = sender.url || "";
  if (!privileged && (!webOrigin(sourceUrl) || sender.origin === "null" ||
      (sender.origin && sender.origin !== webOrigin(sourceUrl)))) {
    return Promise.resolve({ ok: false, error: "untrustedOrigin" });
  }

  switch (msg.type) {
    case "bw:get_state": {
      const generation = bridgeGeneration;
      return sendNative("get_status", {}, 2500).then((res) => {
        if (generation === bridgeGeneration && res && res.ok && res.data) {
          applyBridgeState(res.data);
        }
        return { ok: true, state: bridgeState, rawError: res && !res.ok ? res.message : null };
      });
    }

    case "bw:native": {
      // A content script cannot invoke the popup's unrestricted vault RPC path.
      if (!privileged && !["launch_desktop", "focus_desktop", "unlock_hello", "generate_password"].includes(msg.command)) {
        return Promise.resolve({ ok: false, error: "forbiddenCommand" });
      }
      const generation = bridgeGeneration;
      const requiresUnlocked = ["get_credentials", "get_autofill_profile", "query_logins",
        "query_autofill_profiles", "check_save_candidate", "create_login", "update_login_password"].includes(msg.command);
      const scoped = requiresUnlocked || ["generate_password", "copy_clipboard"].includes(msg.command);
      if (scoped && !bridgeScopeIsCurrent(generation, requiresUnlocked)) {
        return Promise.resolve({ ok: false, error: "sessionChanged" });
      }
      return sendNative(msg.command, msg.command === "unlock_hello" ? {} : (msg.payload || {}), msg.timeoutMs || 45000).then((res) => {
        if (scoped && !bridgeScopeIsCurrent(generation, requiresUnlocked)) {
          return { ok: false, error: "sessionChanged" };
        }
        if (res && res.ok && res.data && typeof res.data.session === "string") {
          applyBridgeState(res.data);
        }
        return res;
      });
    }

    case "bw:fill_item": {
      const targetTabId = privileged ? msg.tabId : sender.tab && sender.tab.id;
      const targetFrameId = privileged ? msg.frameId : sender.frameId;
      if (targetTabId == null) {
        return Promise.resolve({ ok: false, message: "找不到活动标签页" });
      }
      return fillCredentialsInTab(targetTabId, targetFrameId, msg.itemId, privileged ? msg.tabUrl || "" : sourceUrl);
    }

    case "bw:fill_profile": {
      const targetTabId = privileged ? msg.tabId : sender.tab && sender.tab.id;
      const targetFrameId = privileged ? msg.frameId : sender.frameId;
      if (targetTabId == null) {
        return Promise.resolve({ ok: false, message: "找不到活动标签页" });
      }
      return fillProfileInTab(targetTabId, targetFrameId, msg.itemId, privileged ? msg.tabUrl || "" : sourceUrl);
    }

    case "bw:form_submitted": {
      const tabId = sender.tab && sender.tab.id;
      if (
        tabId == null ||
        !bridgeScopeIsCurrent(bridgeGeneration) ||
        !msg.password ||
        !webOrigin(sourceUrl) ||
        webOrigin(msg.url) !== webOrigin(sourceUrl)
      ) {
        return Promise.resolve({ ok: false });
      }
      const generation = bridgeGeneration;
      return sendNative(
        "check_save_candidate",
        {
          url: sourceUrl,
          username: msg.username || "",
          password: msg.password,
        },
        2500
      ).then((check) => {
        if (!bridgeScopeIsCurrent(generation) ||
            !check || !check.ok || !check.data || !check.data.shouldPrompt) {
          return { ok: false };
        }
        clearPendingSaveForTab(tabId);
        const timer = setTimeout(() => clearPendingSaveForTab(tabId), 45000);
        const mode = check.data.mode === "update" ? "update" : "create";
        const existingId = check.data.existingId || null;
        const suggestedName = check.data.suggestedName || msg.title || "新建网站";
        pendingSaveByTab.set(tabId, {
          generation,
          url: sourceUrl,
          frameId: sender.frameId ?? 0,
          name: suggestedName,
          suggestedName,
          mode,
          existingId,
          username: msg.username || "",
          password: msg.password,
          timer,
        });
        // Also trigger banner immediately in case SPA login does not reload the document!
        setTimeout(() => showPendingSaveBanner(tabId), 700);
        return { ok: true };
      });
    }

    case "bw:confirm_save_banner": {
      const tabId = sender.tab && sender.tab.id;
      if (tabId == null) return Promise.resolve({ ok: false });
      const entry = pendingSaveByTab.get(tabId);
      if (!entry) return Promise.resolve({ ok: false, message: "待保存信息已过期" });
      if (!bridgeScopeIsCurrent(entry.generation)) {
        clearPendingSaveForTab(tabId);
        return Promise.resolve({ ok: false, error: "sessionChanged" });
      }
      if (webOrigin(sourceUrl) !== webOrigin(entry.url) || (sender.frameId ?? 0) !== entry.frameId) {
        return Promise.resolve({ ok: false, error: "originChanged" });
      }
      // Both writes wait for the user to allow them in the desktop dialog,
      // so they get the same patience as a Windows Hello prompt.
      if (entry.saving) {
        return Promise.resolve({ ok: false, message: "正在等待桌面端确认…" });
      }
      entry.saving = true;
      const rpc = entry.mode === "update" && entry.existingId
        ? sendNative("update_login_password", {
            id: entry.existingId,
            password: entry.password,
            tabUrl: entry.url,
          }, 120000)
        : sendNative("create_login", {
            name: entry.name,
            username: entry.username,
            password: entry.password,
            uri: entry.url,
          }, 120000);
      return rpc.then((res) => {
        entry.saving = false;
        if (res && res.ok) {
          if (pendingSaveByTab.get(tabId) === entry) {
            clearPendingSaveForTab(tabId);
          }
        } else if (!bridgeScopeIsCurrent(entry.generation)) {
          if (pendingSaveByTab.get(tabId) === entry) {
            clearPendingSaveForTab(tabId);
          }
        }
        return res || { ok: false, message: "保存失败，请重试" };
      });
    }

    case "bw:dismiss_save_banner": {
      const tabId = sender.tab && sender.tab.id;
      if (tabId != null) clearPendingSaveForTab(tabId);
      return Promise.resolve({ ok: true });
    }

    case "bw:inline_query": {
      const url = privileged ? msg.url || "" : sourceUrl;
      if (!bridgeState.desktopRunning || bridgeState.session === "offline") {
        return Promise.resolve({ ok: true, state: bridgeState, matches: [] });
      }
      if (!bridgeState.enabled || bridgeState.session !== "unlocked") {
        return Promise.resolve({ ok: true, state: bridgeState, matches: [] });
      }
      const generation = bridgeGeneration;
      return sendNative("query_logins", { url, query: "", limit: 6 }, 3000).then((res) => {
        if (!bridgeScopeIsCurrent(generation)) return { ok: false, error: "sessionChanged", state: bridgeState, matches: [] };
        return {
          ok: true,
          state: bridgeState,
          matches: (res && res.ok && res.data && res.data.tabMatches) || [],
        };
      });
    }

    default:
      return undefined;
  }
}

browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const result = handleRuntimeMessage(msg, sender);
  if (result && typeof result.then === "function") {
    result
      .then((val) => sendResponse(val))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: "internal",
          message: String((err && err.message) || err),
        })
      );
    return true;
  }
  return undefined;
});

if (browser.runtime && browser.runtime.onInstalled) {
  browser.runtime.onInstalled.addListener(() => {
    setupContextMenus();
    ensurePort();
  });
}

setupContextMenus();
ensurePort();
