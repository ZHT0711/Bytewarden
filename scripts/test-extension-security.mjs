import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const extension = new URL('../apps/Bytewarden.Extension/', import.meta.url);
const background = fs.readFileSync(new URL('background.js', extension), 'utf8');
const content = fs.readFileSync(new URL('content.js', extension), 'utf8');
const event = () => ({ addListener(fn) { this.listener = fn; } });

async function backgroundHarness() {
  const nativeCalls = [], deliveries = [];
  const port = {
    onMessage: event(), onDisconnect: event(),
    postMessage(request) {
      nativeCalls.push(request);
      const data = request.type === 'get_credentials'
        ? { username: 'synthetic-user', password: 'synthetic-secret', totp: '123456' }
        : request.type === 'get_autofill_profile'
          ? { kind: 'card', fields: { number: 'synthetic-number' } }
          : request.type === 'check_save_candidate'
            ? { shouldPrompt: true, suggestedName: 'synthetic', mode: 'create' }
            : {};
      queueMicrotask(() => {
        port.beforeReply?.(request);
        port.onMessage.listener({ id: request.id, ok: true, data });
      });
    },
  };
  const browser = {
    runtime: { id: 'test-extension', getURL: p => `moz-extension://test/${p}`,
      connectNative: () => port, sendMessage: async () => {}, onMessage: event(), onInstalled: event() },
    tabs: { query: async () => [], onActivated: event(), onRemoved: event(), onUpdated: event(),
      sendMessage: async (tabId, message, options) => {
        deliveries.push({ tabId, message, options });
        return { ok: true };
      } },
    action: { setBadgeText: async () => {} },
    contextMenus: { removeAll: async () => {}, create() {}, onClicked: event() },
    commands: { onCommand: event() },
  };
  const context = vm.createContext({ browser, URL, console, setTimeout: () => 1, clearTimeout() {} });
  vm.runInContext(background, context);
  await new Promise(resolve => setImmediate(resolve));
  nativeCalls.length = 0;
  vm.runInContext('bridgeState.session = "unlocked"; bridgeState.accountId = "synthetic-one";', context);
  const sender = { id: browser.runtime.id, url: 'https://good.example/login', frameId: 3, tab: { id: 7 } };
  const popup = { id: browser.runtime.id, url: browser.runtime.getURL('popup.html') };
  return { context, browser, port, sender, popup, nativeCalls, deliveries,
    send: (msg, from = sender) => context.handleRuntimeMessage(msg, from) };
}

test('foreign callers and content RPC cannot read arbitrary native credentials', async () => {
  const h = await backgroundHarness();
  assert.equal((await h.send({ type: 'bw:native', command: 'get_credentials' })).error, 'forbiddenCommand');
  assert.equal((await h.send({ type: 'bw:get_state' }, { ...h.sender, id: 'other' })).error, 'untrustedSender');
  assert.equal((await h.send({ type: 'bw:inline_query' }, { ...h.sender, url: 'about:blank' })).error, 'untrustedOrigin');
  assert.equal(h.nativeCalls.length, 0);
  assert.equal((await h.send({ type: 'bw:native', command: 'get_credentials' }, h.popup)).ok, true);
});

test('content fill is bound to browser-provided tab, frame and origin', async () => {
  const h = await backgroundHarness();
  assert.equal((await h.send({ type: 'bw:fill_item', itemId: 'synthetic', tabId: 999, frameId: 99,
    tabUrl: 'https://evil.example/' })).ok, true);
  const fill = h.deliveries.find(d => d.message.type === 'bw:perform_fill');
  assert.equal(fill.tabId, 7);
  assert.equal(fill.options.frameId, 3);
  assert.equal(fill.message.expectedOrigin, 'https://good.example');
  assert.equal(h.nativeCalls[0].payload.tabUrl, h.sender.url);
});

test('popup fills only the top frame by default, including card profiles', async () => {
  const h = await backgroundHarness();
  for (const type of ['bw:fill_item', 'bw:fill_profile']) {
    assert.equal((await h.send({ type, itemId: 'synthetic', tabId: 7, tabUrl: h.sender.url }, h.popup)).ok, true);
  }
  for (const fill of h.deliveries) {
    assert.equal(fill.options.frameId, 0);
    assert.equal(fill.message.expectedOrigin, 'https://good.example');
  }
});

test('changed destination reports failure and never copies TOTP', async () => {
  const h = await backgroundHarness();
  h.browser.tabs.sendMessage = async () => ({ ok: false, error: 'originChanged' });
  const result = await h.send({ type: 'bw:fill_item', itemId: 'synthetic' });
  assert.equal(result.ok, false);
  assert.equal(h.nativeCalls.some(r => r.type === 'copy_clipboard'), false);
});

test('inline matching ignores forged URLs and rejects non-web destinations', async () => {
  const h = await backgroundHarness();
  vm.runInContext('bridgeState.desktopRunning = true; bridgeState.session = "unlocked";', h.context);
  await h.send({ type: 'bw:inline_query', url: 'https://evil.example/' });
  assert.equal(h.nativeCalls[0].payload.url, h.sender.url);
  assert.equal((await h.send({ type: 'bw:fill_item', tabId: 7, tabUrl: 'file:///secret' }, h.popup)).ok, false);
});

test('save confirmation cannot cross origins or frames after a redirect', async () => {
  const h = await backgroundHarness();
  vm.runInContext('bridgeState.session = "unlocked";', h.context);
  assert.equal((await h.send({ type: 'bw:form_submitted', url: 'https://evil.example/', password: 'synthetic' })).ok, false);
  assert.equal((await h.send({ type: 'bw:form_submitted', url: h.sender.url, password: 'synthetic' })).ok, true);
  for (const sender of [{ ...h.sender, url: 'https://evil.example/' }, { ...h.sender, frameId: 9 }]) {
    assert.equal((await h.send({ type: 'bw:confirm_save_banner' }, sender)).error, 'originChanged');
  }
  assert.equal(h.nativeCalls.some(r => r.type === 'create_login'), false);
  assert.equal((await h.send({ type: 'bw:confirm_save_banner' })).ok, true);
});

test('late fill, popup reads and save responses are discarded after switching accounts', async () => {
  for (const message of [
    { type: 'bw:fill_item', itemId: 'synthetic' },
    { type: 'bw:fill_profile', itemId: 'synthetic' },
    { type: 'bw:native', command: 'get_credentials' },
    { type: 'bw:form_submitted', url: 'https://good.example/login', password: 'synthetic' },
  ]) {
    const h = await backgroundHarness();
    h.port.beforeReply = () => h.context.applyBridgeState({ session: 'unlocked', accountId: 'synthetic-two' });
    assert.equal((await h.send(message, message.type === 'bw:native' ? h.popup : h.sender)).ok, false);
    assert.equal(h.deliveries.length, 0);
    assert.equal(vm.runInContext('pendingSaveByTab.size', h.context), 0);
  }
});

function contentHarness() {
  class Input {
    value = '';
    type = 'password';
    focus() {}
    dispatchEvent() {}
    getAttribute() { return ''; }
    getBoundingClientRect() { return { width: 100, height: 30 }; }
  }
  const field = new Input();
  const onMessage = event();
  const context = vm.createContext({
    window: {}, document: { activeElement: field, addEventListener() {} },
    browser: { runtime: { id: 'test-extension', onMessage } },
    location: { origin: 'https://good.example', protocol: 'https:', href: 'https://good.example/login' },
    HTMLInputElement: Input, HTMLSelectElement: class {}, Event: class {}, InputEvent: class {},
  });
  vm.runInContext(content, context);
  return { field, send: msg => {
    let response;
    onMessage.listener(msg, { id: 'test-extension' }, value => { response = value; });
    return response;
  } };
}

test('content script rejects stale or missing origins before accessing the form', () => {
  const h = contentHarness();
  for (const type of ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password', 'bw:show_save_banner']) {
    for (const expectedOrigin of [undefined, 'https://evil.example', 'http://good.example']) {
      assert.equal(h.send({ type, expectedOrigin, password: 'synthetic' }).error, 'originChanged');
      assert.equal(h.field.value, '');
    }
  }
});

test('a same-origin generated password still reaches the selected input', () => {
  const h = contentHarness();
  assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, true);
  assert.equal(h.field.value, 'synthetic');
});
