import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const extension = new URL(process.env.BYTEWARDEN_EXTENSION_URL || '../apps/Bytewarden.Extension/', import.meta.url);
const background = fs.readFileSync(new URL('background.js', extension), 'utf8');
const content = fs.readFileSync(new URL('content.js', extension), 'utf8');
const popupSource = fs.readFileSync(new URL('popup.js', extension), 'utf8');
const popupHtml = fs.readFileSync(new URL('popup.html', extension), 'utf8');
const event = () => ({ addListener(fn) { this.listener = fn; } });

async function backgroundHarness() {
  const nativeCalls = [], deliveries = [];
  const port = {
    onMessage: event(), onDisconnect: event(),
    postMessage(request) {
      nativeCalls.push(request);
      const data = port.responseFor?.(request) ?? (request.type === 'get_credentials'
        ? { username: 'synthetic-user', password: 'synthetic-secret', totp: '123456' }
        : request.type === 'get_autofill_profile'
          ? { kind: 'card', fields: { number: 'synthetic-number' } }
          : request.type === 'generate_password'
            ? { value: 'synthetic-generated' }
            : request.type === 'query_logins'
              ? { tabMatches: [{ id: 'synthetic', name: 'private-old-item' }] }
              : request.type === 'check_save_candidate'
                ? { shouldPrompt: true, suggestedName: 'synthetic', mode: 'create' }
                : {});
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
        if (message.type === 'bw:prepare_fill') return { ok: true, ticket: 'test-ticket' };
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
  vm.runInContext('bridgeState.desktopRunning = true; bridgeState.session = "unlocked"; bridgeState.accountId = "synthetic-one";', context);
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

test('late vault lists, generated passwords and popup clipboard replies are scoped', async () => {
  for (const change of [
    { accountId: 'synthetic-two' }, { session: 'locked' }, { enabled: false }, { desktopRunning: false },
  ]) {
    for (const message of [
      { type: 'bw:inline_query' },
      ...['query_logins', 'query_autofill_profiles', 'get_credentials', 'get_autofill_profile',
        'generate_password', 'copy_clipboard'].map(command => ({ type: 'bw:native', command })),
    ]) {
      const h = await backgroundHarness();
      h.port.beforeReply = () => h.context.applyBridgeState(change);
      const result = await h.send(message, message.type === 'bw:native' ? h.popup : h.sender);
      assert.equal(result.error, 'sessionChanged', `${message.command || message.type}: ${JSON.stringify(change)}`);
      assert.equal(JSON.stringify(result).includes('private-old-item'), false);
      assert.equal(h.deliveries.length, 0);
    }
  }
});

test('late successful fill replies never copy TOTP after a session change', async () => {
  for (const type of ['bw:fill_item', 'bw:fill_profile']) {
    const h = await backgroundHarness();
    h.browser.tabs.sendMessage = async (_, message) => {
      if (message.type === 'bw:prepare_fill') return { ok: true, ticket: 'test-ticket' };
      h.context.applyBridgeState({ accountId: 'synthetic-two' });
      return { ok: true };
    };
    assert.equal((await h.send({ type, itemId: 'synthetic' })).error, 'sessionChanged');
    assert.equal(h.nativeCalls.some(request => request.type === 'copy_clipboard'), false);
  }
});

test('right-click and keyboard autofill discard a list from the previous account', async () => {
  for (const keyboard of [false, true]) {
    const h = await backgroundHarness();
    const tab = { id: 7, url: h.sender.url };
    h.browser.tabs.query = async query => query.active ? [tab] : [];
    h.port.beforeReply = request => {
      if (request.type !== 'query_logins') return;
      h.port.beforeReply = null;
      h.context.applyBridgeState({ accountId: 'synthetic-two' });
    };
    if (keyboard) await h.browser.commands.onCommand.listener('autofill-active');
    else await h.browser.contextMenus.onClicked.listener({ menuItemId: 'bw-fill-best' }, tab);
    assert.equal(h.nativeCalls.some(request => request.type === 'get_credentials'), false);
    assert.equal(h.deliveries.some(delivery => delivery.message.type === 'bw:perform_fill'), false);
  }
});

test('context menu generation never copies a password, including after success', async () => {
  for (const scenario of ['success', 'rejected', 'switched', 'non-web']) {
    const h = await backgroundHarness();
    h.browser.tabs.sendMessage = async (_, message) => {
      if (message.type === 'bw:prepare_fill') return { ok: true, ticket: 'test-ticket' };
      if (scenario === 'switched') h.context.applyBridgeState({ session: 'locked' });
      return { ok: scenario !== 'rejected' };
    };
    await h.browser.contextMenus.onClicked.listener({ menuItemId: 'bw-generate-fill' },
      { id: 7, url: scenario === 'non-web' ? 'file:///private' : h.sender.url });
    assert.equal(h.nativeCalls.some(request => request.type === 'copy_clipboard'), false);
    if (scenario === 'success') assert.ok(h.nativeCalls.some(request => request.type === 'generate_password'));
    if (scenario === 'non-web') assert.equal(h.nativeCalls.length, 0);
  }
});

test('late status snapshots cannot overwrite a newer account notification', async () => {
  const h = await backgroundHarness();
  h.port.responseFor = () => ({ session: 'unlocked', accountId: 'synthetic-one' });
  h.port.beforeReply = () => h.context.applyBridgeState({ accountId: 'synthetic-two' });
  const result = await h.send({ type: 'bw:get_state' });
  assert.equal(result.state.accountId, 'synthetic-two');
});

function contentHarness({ protocol = 'https:', hostname = 'good.example', port = '', opaque = false, confirmed = false, frame = 'top' } = {}) {
  const inputs = [];
  let layoutReads = 0;
  class Input {
    isConnected = true;
    value = '';
    type = 'password';
    focus() {}
    closest() { return null; }
    dispatchEvent() {}
    getAttribute(name) { return name === 'autocomplete' ? (this.autocomplete || '') : ''; }
    getBoundingClientRect() { layoutReads++; return { width: this.width ?? 100, height: 30 }; }
  }
  const field = new Input();
  const onMessage = event();
  let confirmations = 0;
  const hostPart = port ? `${hostname}:${port}` : hostname;
  const pageOrigin = `${protocol}//${hostPart}`;
  const frameWindow = { addEventListener() {} };
  frameWindow.top = frame === 'top' ? frameWindow : { location: { origin: pageOrigin } };
  if (frame === 'cross-origin') {
    Object.defineProperty(frameWindow.top, 'location', { get() { throw new Error('SecurityError'); } });
  }
  frameWindow.parent = frameWindow.top;
  let now = 0;
  const context = vm.createContext({
    crypto: { randomUUID: () => crypto.randomUUID() }, performance: { now: () => now },
    origin: opaque ? 'null' : pageOrigin,
    confirm() { confirmations++; return confirmed; },
    window: frameWindow, document: { activeElement: field, addEventListener() {}, querySelectorAll() { return inputs; } },
    browser: { runtime: { id: 'test-extension', onMessage } },
    location: { origin: pageOrigin, protocol, hostname, href: `${pageOrigin}/login` },
    HTMLInputElement: Input, HTMLSelectElement: class {}, Event: class {}, InputEvent: class {},
  });
  vm.runInContext(content, context);
  const send = msg => {
    let response;
    onMessage.listener(msg, { id: 'test-extension' }, value => { response = value; });
    return response;
  };
  const prepare = () => send({ type: 'bw:prepare_fill', expectedOrigin: pageOrigin, expectedUrl: context.location.href });
  return { field, inputs, Input, get layoutReads() { return layoutReads; }, context, prepare, raw: send, advance: ms => { now += ms; },
    get confirmations() { return confirmations; }, send: msg => {
      if (!msg.ticket && ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password'].includes(msg.type)) {
        msg = { ...msg, ticket: prepare()?.ticket };
      }
      return send(msg);
    } };

}

test('login fill and form inspection skip layout reads for unrelated controls', t => {
  const counts = [];
  for (const unrelated of [20, 1000]) {
    for (const kind of ['fill', 'inspect']) {
      const h = contentHarness();
      const make = (type, name, extras = {}) => Object.assign(new h.Input(), { type, name }, extras);
      const username = make('email', 'username', { value: 'fixture-user' });
      const collapsed = make('email', 'username', { width: 0 });
      const otp = make('tel', 'verification', { autocomplete: 'one-time-code' });
      const local = [username, collapsed, h.field, otp];
      const form = { querySelectorAll: () => local };
      for (const field of local) field.form = form;
      h.field.value = 'fixture-password';
      h.inputs.push(...Array.from({ length: unrelated }, () => make('search', 'search')), ...local);

      if (kind === 'fill') {
        assert.equal(h.send({ type: 'bw:perform_fill', expectedOrigin: 'https://good.example',
          username: 'fixture-filled', password: 'fixture-new', totp: '123456' }).ok, true);
        assert.equal(username.value, 'fixture-filled');
        assert.equal(collapsed.value, '');
        assert.equal(h.field.value, 'fixture-new');
        assert.equal(otp.value, '123456');
      } else {
        const result = h.send({ type: 'bw:inspect_page_form' });
        assert.equal(result.username, 'fixture-user');
        assert.equal(result.password, 'fixture-password');
      }
      t.diagnostic(kind + ': ' + h.layoutReads + ' geometry reads for ' + h.inputs.length + ' inputs');
      counts.push(h.layoutReads);
    }
  }
  assert.ok(counts.every(n => n < 12), 'geometry reads should depend on relevant fields, not page size');
});

test('login discovery preserves form ownership, scoped OTP priority and document fallback', () => {
  const h = contentHarness();
  const make = (type, autocomplete = '') => Object.assign(new h.Input(), { type, autocomplete });
  const form = { querySelectorAll: () => [h.field, scopedOtp] };
  const externalUser = Object.assign(make('email'), { form }); // outside the form, but associated with it
  const otherUser = Object.assign(make('email'), { form: {} });
  const earlierOtp = make('tel', 'one-time-code');
  const scopedOtp = Object.assign(make('tel', 'one-time-code'), { form });
  h.field.form = form;
  h.inputs.push(earlierOtp, externalUser, otherUser, h.field, scopedOtp);
  const message = { type: 'bw:perform_fill', expectedOrigin: 'https://good.example',
    username: 'fixture-user', password: 'fixture-pw', totp: '123456' };
  assert.equal(h.send(message).ok, true);
  assert.equal(externalUser.value, 'fixture-user');
  assert.equal(otherUser.value, '');
  assert.equal(earlierOtp.value, '');
  assert.equal(scopedOtp.value, '123456');

  // With an explicitly marked username in focus and no local password,
  // preserve the existing document fallback rather than silently dropping the fill.
  h.field.type = 'text';
  h.field.autocomplete = 'username';
  const externalPassword = make('password');
  h.inputs.push(externalPassword);
  assert.equal(h.send({ ...message, totp: '' }).ok, true);
  assert.equal(h.field.value, 'fixture-user');
  assert.equal(externalPassword.value, 'fixture-pw');
});

test('content script rejects stale or missing origins before accessing the form', () => {
  const h = contentHarness();
  for (const type of ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password', 'bw:show_save_banner']) {
    for (const expectedOrigin of [undefined, 'https://evil.example', 'http://good.example']) {
      assert.equal(h.send({ type, expectedOrigin, password: 'synthetic' }).error, 'originChanged');
      assert.equal(h.field.value, '');
    }
  }
});

test('opaque and inconsistent browser-reported origins cannot request vault RPC', async () => {
  const h = await backgroundHarness();
  vm.runInContext('bridgeState.desktopRunning = true;', h.context);
  for (const origin of ['null', 'https://evil.example']) {
    assert.equal((await h.send({ type: 'bw:inline_query' }, { ...h.sender, origin })).error, 'untrustedOrigin');
  }
  assert.equal(h.nativeCalls.length, 0);
  await h.send({ type: 'bw:inline_query' }, { ...h.sender, origin: 'https://good.example' });
  assert.equal(h.nativeCalls[0].type, 'query_logins');
});

test('HTTP pages refuse login, card and generated-password fills', () => {
  const h = contentHarness({ protocol: 'http:' });
  for (const type of ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password']) {
    assert.equal(h.send({ type, expectedOrigin: 'http://good.example', password: 'synthetic' }).error, 'unsafePage');
    assert.equal(h.field.value, '');
  }
  assert.equal(h.confirmations, 0);
});

test('HTTP cannot be overridden and HTTPS works without a prompt', () => {
  for (const protocol of ['http:', 'https:']) {
    const h = contentHarness({ protocol, confirmed: true });
    assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: `${protocol}//good.example`, password: 'synthetic' }).ok, protocol === 'https:');
    assert.equal(h.field.value, protocol === 'https:' ? 'synthetic' : '');
    assert.equal(h.confirmations, 0);
  }
});

test('opaque sandbox frames reject fills even if their visible URL matches', () => {
  const h = contentHarness({ opaque: true, confirmed: true });
  for (const type of ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password']) {
    assert.equal(h.send({ type, expectedOrigin: 'https://good.example', password: 'synthetic' }).error, 'unsafePage');
  }
  assert.equal(h.field.value, '');
  assert.equal(h.confirmations, 0);
});

test('unavailable and non-login inputs never report a successful credential fill', () => {
  const h = contentHarness();
  h.field.type = 'text';
  h.field.name = 'search';
  assert.equal(h.send({ type: 'bw:perform_fill', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, false);
  assert.equal(h.field.value, '');
  h.field.type = 'password';
  h.field.disabled = true;
  assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, false);
  assert.equal(h.field.value, '');
  assert.equal(h.send({ type: 'bw:perform_profile_fill', expectedOrigin: 'https://good.example', kind: 'card', fields: { number: 'synthetic' } }).ok, false);
});

test('cross-origin frames block every fill entry point', () => {
  for (const type of ['bw:perform_fill', 'bw:perform_profile_fill', 'bw:fill_generated_password']) {
    const h = contentHarness({ frame: 'cross-origin' });
    assert.equal(h.send({ type, expectedOrigin: 'https://good.example', password: 'synthetic' }).error, 'unsafePage');
    assert.equal(h.field.value, '');
    assert.equal(h.confirmations, 0);
  }
});

test('only same-origin embedded frames can fill', () => {
  for (const frame of ['same-origin', 'cross-origin']) {
    const h = contentHarness({ frame, confirmed: true });
    assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, frame === 'same-origin');
    assert.equal(h.field.value, frame === 'same-origin' ? 'synthetic' : '');
    assert.equal(h.confirmations, 0);
  }
});

async function popupHarness({ url = 'https://good.example/login', rejectFill = false, pageOptions = {}, storageData = null } = {}) {
  const page = contentHarness(pageOptions);
  const nodes = new Map();
  const nativeCalls = [], deliveries = [], clipboardWrites = [];
  let ready;
  const onMessage = event();
  function node(id) {
    if (!nodes.has(id)) {
      const classes = new Set();
      nodes.set(id, {
        textContent: '', value: '', checked: false, handlers: {}, children: [],
        classList: { add(c) { classes.add(c); }, remove(c) { classes.delete(c); },
          toggle(c, on) { if (on ?? !classes.has(c)) classes.add(c); else classes.delete(c); } },
        replaceChildren(...children) { this.children = children; },
        appendChild(child) { this.children.push(child); },
        append(...children) { this.children.push(...children); },
        addEventListener(type, handler) { this.handlers[type] = handler; },
      });
    }
    return nodes.get(id);
  }
  const storage = storageData ? {
    local: {
      get: async key => typeof key === 'string' ? { [key]: storageData[key] } : { ...storageData },
      set: async patch => { Object.assign(storageData, patch); },
    },
  } : undefined;
  const browser = {
    tabs: { query: async () => [{ id: 7, url }],
      sendMessage: async (tabId, message, options) => {
        deliveries.push({ tabId, message, options });
        return rejectFill ? { ok: false, error: 'originChanged' } : page.raw(message);
      } },
    runtime: { onMessage, sendMessage: async message => {
      if (message.type === 'bw:native') nativeCalls.push(message);
      return { ok: true };
    } },
    ...(storage ? { storage } : {}),
  };
  let created = 0;
  const context = vm.createContext({
    URL, setTimeout: () => 1, clearTimeout() {},
    navigator: { clipboard: { writeText: async text => { clipboardWrites.push(text); } } },
    document: { getElementById: node, querySelectorAll: () => [],
      createElement: () => node(`created-${created++}`),
      addEventListener(type, handler) { if (type === 'DOMContentLoaded') ready = handler; } },
    browser,
  });
  vm.runInContext(popupSource, context);
  await ready();
  node('gen-output').textContent = 'synthetic-generated';
  return { page, deliveries, nativeCalls, clipboardWrites, node, context, browser,
    state: state => onMessage.listener({ type: 'bw:state_changed', state }),
    fill: () => node('btn-gen-fill').handlers.click() };
}

test('popup generator fills the top frame and copies only on explicit request', async () => {
  const h = await popupHarness();
  await h.fill();
  assert.equal(h.page.field.value, 'synthetic-generated');
  assert.equal(h.deliveries[0].message.expectedOrigin, 'https://good.example');
  assert.equal(h.deliveries[0].options.frameId, 0);
  assert.match(h.node('toast').textContent, /已填入/);
  assert.equal(h.nativeCalls.length, 0);
  assert.equal(h.clipboardWrites.length, 0);
  await h.node('btn-gen-copy').handlers.click();
  assert.equal(h.nativeCalls.length, 1);
  assert.equal(h.nativeCalls[0].command, 'copy_clipboard');
});

test('popup generator fills only an eligible focused password box and explains a refusal', async () => {
  for (const [type, autocomplete, connected, allowed] of [
    ['search', '', true, false], ['text', 'username', true, false],
    ['password', 'one-time-code', true, false], ['password', 'cc-csc', true, false],
    ['password', '', false, false], ['text', 'section-signup new-password', true, true],
  ]) {
    const h = await popupHarness();
    Object.assign(h.page.field, { type, autocomplete, isConnected: connected });
    await h.fill();
    assert.equal(h.page.field.value, allowed ? 'synthetic-generated' : '');
    assert.equal(h.nativeCalls.some(c => c.command === 'copy_clipboard'), false);
    assert.equal(h.clipboardWrites.length, 0);
    if (!allowed) assert.match(h.node('toast').textContent, /请先点选网页中的密码框/);
  }
});

test('popup generator never copies or reports success when a destination rejects filling', async () => {
  for (const options of [{ rejectFill: true }, { url: 'https://other.example/login' }, { url: 'file:///private' }]) {
    const h = await popupHarness(options);
    await h.fill();
    assert.equal(h.page.field.value, '');
    assert.equal(h.nativeCalls.length, 0);
    assert.equal(h.clipboardWrites.length, 0);
    assert.doesNotMatch(h.node('toast').textContent, /已填入/);
  }
});

const popupUnlocked = { desktopRunning: true, enabled: true, session: 'unlocked', accountId: 'one' };
const deferred = () => {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
};

test('popup removes old account lists, passwords and drafts on every scope change', async () => {
  for (const change of [{ session: 'locked' }, { accountId: 'two' }, { enabled: false }, { desktopRunning: false }]) {
    const h = await popupHarness();
    h.state(popupUnlocked);
    h.node('gen-output').textContent = 'private-generated';
    for (const id of ['new-password', 'new-username', 'new-name', 'new-uri', 'pin-unlock-input']) h.node(id).value = 'private';
    for (const id of ['list-results', 'list-tab-matches', 'list-cards', 'list-identities']) h.node(id).appendChild({ private: true });
    h.state({ ...popupUnlocked, ...change });
    assert.equal(h.node('gen-output').textContent, '');
    assert.equal(h.node('new-password').type, 'password');
    for (const id of ['new-password', 'new-username', 'new-name', 'new-uri', 'pin-unlock-input']) assert.equal(h.node(id).value, '');
    for (const id of ['list-results', 'list-tab-matches', 'list-cards', 'list-identities']) assert.equal(h.node(id).children.length, 0);
  }
});

test('popup search and generator retain the latest result when replies arrive out of order', async () => {
  const h = await popupHarness();
  h.state(popupUnlocked);
  const requests = [];
  h.browser.runtime.sendMessage = message => {
    const result = deferred();
    requests.push({ ...result, message });
    return result.promise;
  };
  h.node('search-input').value = 'old';
  const oldSearch = h.context.refreshVaultList();
  h.node('search-input').value = 'latest';
  const newSearch = h.context.refreshVaultList();
  requests[1].resolve({ ok: true, data: { results: [{ id: 'new', name: 'latest' }] } });
  await newSearch;
  requests[0].resolve({ ok: true, data: { results: [{ id: 'old', name: 'obsolete' }] } });
  await oldSearch;
  assert.equal(h.node('list-results').children[0].children[0].children[0].textContent, 'latest');
  const oldGenerator = h.context.refreshGeneratedPassword();
  const newGenerator = h.context.refreshGeneratedPassword();
  requests[3].resolve({ ok: true, data: { value: 'latest-password' } });
  await newGenerator;
  requests[2].resolve({ ok: true, data: { value: 'obsolete-password' } });
  assert.equal(await oldGenerator, '');
  assert.equal(h.node('gen-output').textContent, 'latest-password');
});

test('popup ignores in-flight vault, profile, generator and form replies after locking', async () => {
  for (const operation of ['vault', 'profiles', 'generator', 'form']) {
    const h = await popupHarness();
    h.state(popupUnlocked);
    const result = deferred();
    h.browser.runtime.sendMessage = () => result.promise;
    h.browser.tabs.sendMessage = () => result.promise;
    const pending = operation === 'vault' ? h.context.refreshVaultList()
      : operation === 'profiles' ? h.context.refreshProfilesList()
      : operation === 'generator' ? h.context.refreshGeneratedPassword()
      : h.node('btn-read-form').handlers.click();
    h.state({ ...popupUnlocked, session: 'locked' });
    result.resolve({ ok: true, password: 'private', username: 'private', data: {
      results: [{ id: 'private', name: 'private' }], cards: [{ id: 'private' }], value: 'private',
    } });
    await pending;
    assert.equal(h.node('gen-output').textContent, '');
    assert.equal(h.node('new-password').value, '');
    assert.equal(h.node('list-results').children.length, 0);
    assert.equal(h.node('list-cards').children.length, 0);
  }
});

test('new-login generator keeps the draft masked and separate from the generator tab', async () => {
  const h = await popupHarness();
  h.state(popupUnlocked);
  h.node('gen-output').textContent = 'synthetic-existing-preview';
  h.browser.runtime.sendMessage = async () => ({ ok: true, data: { value: 'synthetic-draft' } });
  await h.node('btn-new-gen').handlers.click();
  assert.equal(h.node('new-password').value, 'synthetic-draft');
  assert.equal(h.node('new-password').type, 'password');
  assert.equal(h.node('gen-output').textContent, 'synthetic-existing-preview');
});

test('new-login generator does not overwrite a newer edit, import, request or session', async () => {
  for (const action of ['edit', 'import', 'generate-again', 'lock']) {
    const h = await popupHarness();
    h.state(popupUnlocked);
    const delayed = deferred();
    h.browser.runtime.sendMessage = () => delayed.promise;
    const pending = h.node('btn-new-gen').handlers.click();
    let expected = '';
    if (action === 'edit') {
      h.node('new-password').value = expected = 'synthetic-typed';
      h.node('new-password').handlers.input();
    } else if (action === 'import') {
      h.browser.tabs.sendMessage = async () => ({ password: 'synthetic-import' });
      await h.node('btn-read-form').handlers.click();
      expected = 'synthetic-import';
    } else if (action === 'generate-again') {
      h.browser.runtime.sendMessage = async () => ({ ok: true, data: { value: 'synthetic-new' } });
      await h.node('btn-new-gen').handlers.click();
      expected = 'synthetic-new';
    } else {
      h.state({ ...popupUnlocked, session: 'locked' });
    }
    delayed.resolve({ ok: true, data: { value: 'synthetic-old' } });
    await pending;
    assert.equal(h.node('new-password').value, expected, action);
    assert.equal(h.node('gen-output').textContent, '', action);
  }
});

test('popup does not copy a generated password after lock during filling', async () => {
  const h = await popupHarness();
  h.state(popupUnlocked);
  h.node('gen-output').textContent = 'private';
  h.browser.tabs.sendMessage = async () => {
    h.state({ ...popupUnlocked, session: 'locked' });
    return { ok: true };
  };
  await h.fill();
  assert.equal(h.nativeCalls.some(call => call.command === 'copy_clipboard'), false);
  assert.doesNotMatch(h.node('toast').textContent, /已填入/);
});

test('a same-origin generated password still reaches the selected input', () => {
  const h = contentHarness();
  assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, true);
  assert.equal(h.field.value, 'synthetic');
});

test('a password update names the page it came from and waits for the desktop dialog', async () => {
  const h = await backgroundHarness();
  h.port.responseFor = request => request.type === 'check_save_candidate'
    ? { shouldPrompt: true, mode: 'update', existingId: 'synthetic-existing', suggestedName: 'synthetic' }
    : {};
  vm.runInContext('bridgeState.session = "unlocked";', h.context);
  assert.equal((await h.send({ type: 'bw:form_submitted', url: h.sender.url, username: 'synthetic-user',
    password: 'synthetic-new' })).ok, true);
  h.nativeCalls.length = 0;
  assert.equal((await h.send({ type: 'bw:confirm_save_banner' })).ok, true);
  const update = h.nativeCalls.find(r => r.type === 'update_login_password');
  // The desktop binds the change to the item's sites, so it has to know the page.
  // The payload comes from another realm, so it is compared as data.
  assert.deepEqual(JSON.parse(JSON.stringify(update.payload)),
    { id: 'synthetic-existing', password: 'synthetic-new', tabUrl: h.sender.url });
});

test('only a password field the user typed in is reported as a submission', () => {
  const listeners = {}, sent = [];
  class Input {
    value = 'value-the-page-chose'; type = 'password'; form = null;
    focus() {} closest() { return null; } dispatchEvent() {} getAttribute() { return ''; }
    getBoundingClientRect() { return { width: 100, height: 30 }; }
  }
  class Form {
    querySelector() { return field; }
    querySelectorAll() { return [field]; }
  }
  const field = new Input();
  field.form = new Form();
  const frameWindow = { addEventListener() {} };
  frameWindow.top = frameWindow;
  vm.runInContext(content, vm.createContext({
    origin: 'https://good.example', confirm() { return true; }, window: frameWindow,
    document: { activeElement: field, title: 'Synthetic', querySelectorAll: () => [],
      addEventListener(type, handler) { (listeners[type] ||= []).push(handler); } },
    browser: { runtime: { id: 'test-extension', onMessage: event(),
      sendMessage: message => { sent.push(message); return Promise.resolve({ ok: true }); } } },
    location: { origin: 'https://good.example', protocol: 'https:', hostname: 'good.example', href: 'https://good.example/login' },
    HTMLInputElement: Input, HTMLFormElement: Form, HTMLSelectElement: class {}, Event: class {}, InputEvent: class {},
  }));
  // `form.requestSubmit()` and `dispatchEvent` produce events a page can make itself.
  const fire = (type, target, isTrusted) => (listeners[type] || []).forEach(handler => handler({ target, isTrusted }));
  const submit = () => fire('submit', field.form, false);

  // A page that fills in a guess and submits it is never reported: the desktop
  // would otherwise compare the guess with the saved password, and the page
  // could watch for the banner.
  submit();
  assert.equal(sent.length, 0);
  fire('input', field, false);
  fire('input', { type: 'text' }, true);
  fire('click', field, true);
  submit();
  assert.equal(sent.length, 0, 'page-made events, other fields and clicks do not count');

  // The user's own typing is reported once per bout of it.
  fire('input', field, true);
  submit();
  assert.deepEqual(sent.map(message => message.type), ['bw:form_submitted']);
  assert.equal(sent[0].password, 'value-the-page-chose');
  assert.equal(sent[0].url, 'https://good.example/login');
  submit();
  assert.equal(sent.length, 1, 'the same typing is not reported twice');

  // Another password field that nobody typed in is not reported.
  const second = new Input();
  second.form = field.form;
  field.form.querySelector = () => second;
  submit();
  assert.equal(sent.length, 1);
  fire('input', second, true);
  submit();
  assert.equal(sent.length, 2, 'typing in another password field is reported');
});

test('document authorization is one-shot, expires and cannot survive navigation or lock', () => {
  for (const scenario of ['missing', 'reload', 'url', 'timeout', 'lock', 'replaced', 'reuse', 'hidden']) {
    let h = contentHarness();
    const msg = { type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example',
      ticket: h.prepare().ticket, password: 'synthetic' };
    assert.ok(msg.ticket);
    if (scenario === 'missing') delete msg.ticket;
    if (scenario === 'reload') h = contentHarness();
    if (scenario === 'url') h.context.location.href += '?changed';
    if (scenario === 'timeout') h.advance(60_000);
    if (scenario === 'lock') h.raw({ type: 'bw:vault_locked' });
    if (scenario === 'replaced') h.prepare();
    if (scenario === 'hidden') h.context.document.hidden = true;
    if (scenario === 'reuse') { assert.equal(h.raw(msg).ok, true); h.field.value = ''; }
    assert.equal(h.raw(msg).ok, false, scenario);
    assert.equal(h.field.value, '', scenario);
  }
});

test('fill refuses invisible, detached and focus-hidden controls', () => {
  for (const scenario of ['detached', 'hidden', 'focus']) {
    const h = contentHarness();
    if (scenario === 'detached') h.field.isConnected = false;
    if (scenario === 'hidden') h.field.checkVisibility = () => false;
    if (scenario === 'focus') h.field.focus = () => { h.field.checkVisibility = () => false; };
    assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: 'https://good.example', password: 'synthetic' }).ok, false);
    assert.equal(h.field.value, '');
  }
});

test('preflight failure avoids native disclosure, successful fill never auto-copies the OTP', async () => {
  for (const type of ['bw:fill_item', 'bw:fill_profile']) {
    const h = await backgroundHarness();
    const ok = await h.send({ type, itemId: 'synthetic' });
    assert.equal(ok.ok, true);
    assert.equal(h.deliveries[0].message.ticket, 'test-ticket');
    assert.equal(h.nativeCalls.some(r => r.type === 'copy_clipboard'), false);
    h.nativeCalls.length = 0;
    h.browser.tabs.sendMessage = async () => ({ ok: false });
    assert.equal((await h.send({ type, itemId: 'synthetic' })).ok, false);
    assert.equal(h.nativeCalls.length, 0);
  }
});

test('quick fill asks for a selection when multiple logins match', async () => {
  for (const keyboard of [true, false]) {
    const h = await backgroundHarness();
    const tab = { id: 7, url: h.sender.url };
    h.browser.tabs.query = async () => [tab];
    h.port.responseFor = () => ({ tabMatches: [{ id: 'one' }, { id: 'two' }] });
    if (keyboard) await h.browser.commands.onCommand.listener('autofill-active');
    else await h.browser.contextMenus.onClicked.listener({ menuItemId: 'bw-fill-best' }, tab);
    assert.equal(h.nativeCalls.some(r => r.type === 'get_credentials'), false);
    assert.equal(h.deliveries.find(d => d.message.type === 'bw:choose_login').message.ticket, 'test-ticket');
  }
});

test('locked quick fill uses one scoped Hello result and refuses account changes', async () => {
  for (const mode of ['reply', 'broadcast', 'switch', 'relock', 'cancel']) {
    const h = await backgroundHarness();
    const url = h.sender.url;
    vm.runInContext('bridgeState.session = "locked"; bridgeState.helloEnabled = true', h.context);
    h.browser.tabs.query = async q => q.active ? [{ id: 7, url }] : [];
    const status = { session: 'unlocked', accountId: 'synthetic-one' };
    h.port.responseFor = request => request.type === 'unlock_hello'
      ? mode === 'cancel' ? {} : { ...status, fillItem: 'one', helloTicket: 'once' } : undefined;
    h.port.beforeReply = request => {
      if (request.type !== 'unlock_hello') return;
      if (mode === 'switch') h.context.applyBridgeState({ ...status, accountId: 'synthetic-two' });
      if (mode === 'broadcast' || mode === 'relock') h.context.applyBridgeState(status);
      if (mode === 'relock') h.context.applyBridgeState({ session: 'locked' });
    };
    await h.browser.commands.onCommand.listener('autofill-active');
    const unlocks = h.nativeCalls.filter(r => r.type === 'unlock_hello');
    assert.equal(unlocks.length, 1);
    assert.equal(unlocks[0].payload.fillUrl, url);
    const secrets = h.nativeCalls.filter(r => r.type === 'get_credentials');
    const allowed = ['reply', 'broadcast'].includes(mode);
    assert.equal(secrets.length, Number(allowed), mode);
    if (allowed) {
      assert.equal(secrets[0].payload.helloTicket, 'once');
      assert.equal(secrets[0].payload.id, 'one');
      assert.equal(h.deliveries.filter(d => d.message.type === 'bw:perform_fill').length, 1);
    }
    assert.equal(vm.runInContext('bridgeState.helloTicket', h.context), undefined);
  }
});

test('popup disabled-integration state hides launch button and offers focus_desktop', async () => {
  const h = await popupHarness();
  h.state({ ...popupUnlocked, enabled: false });
  const classes = id => {
    const el = h.node(id);
    const seen = new Set();
    return { el, seen };
  };
  let launchHidden = false, openHidden = false;
  const origLaunch = h.node('btn-launch-desktop').classList;
  const origOpen = h.node('btn-open-desktop-settings').classList;
  h.node('btn-launch-desktop').classList = {
    add(c) { if (c === 'hidden') launchHidden = true; origLaunch.add(c); },
    remove(c) { if (c === 'hidden') launchHidden = false; origLaunch.remove(c); },
    toggle(c, on) { if (c === 'hidden') launchHidden = Boolean(on); origLaunch.toggle(c, on); },
  };
  h.node('btn-open-desktop-settings').classList = {
    add(c) { if (c === 'hidden') openHidden = true; origOpen.add(c); },
    remove(c) { if (c === 'hidden') openHidden = false; origOpen.remove(c); },
    toggle(c, on) { if (c === 'hidden') openHidden = Boolean(on); origOpen.toggle(c, on); },
  };
  h.state({ ...popupUnlocked, enabled: false });
  assert.equal(launchHidden, true);
  assert.equal(openHidden, false);
  h.state({ ...popupUnlocked, desktopRunning: false, session: 'offline', enabled: true });
  assert.equal(launchHidden, false);
  assert.equal(openHidden, true);
});

test('popup vault and profile query failures show inline errors and recover on retry', async () => {
  const h = await popupHarness();
  h.state(popupUnlocked);
  h.browser.runtime.sendMessage = async () => ({ ok: false, message: '原生通信断开' });
  await h.context.refreshVaultList();
  assert.equal(h.node('vault-error-msg').textContent, '原生通信断开');
  await h.context.refreshProfilesList();
  assert.equal(h.node('profiles-error-msg').textContent, '原生通信断开');

  h.browser.runtime.sendMessage = async (msg) => {
    if (msg.command === 'query_logins') return { ok: true, data: { results: [{ id: '1', name: 'Recovered' }] } };
    return { ok: true, data: { cards: [{ id: 'c1', name: 'Card' }], identities: [] } };
  };
  await h.node('btn-retry-vault').handlers.click();
  assert.equal(h.node('list-results').children[0].children[0].children[0].textContent, 'Recovered');
  await h.node('btn-retry-profiles').handlers.click();
  assert.equal(h.node('list-cards').children.length, 1);
});

test('popup create-login validates required fields with ARIA and resets all four fields on save', async () => {
  const h = await popupHarness();
  h.state(popupUnlocked);
  h.node('create-form-error').id = 'create-form-error';
  await h.node('btn-save-login').handlers.click();
  assert.equal(h.node('new-name')['aria-invalid'], 'true');
  assert.equal(h.node('new-name')['aria-describedby'], 'create-form-error');
  assert.equal(h.nativeCalls.some(c => c.command === 'create_login'), false);

  h.node('new-name').value = 'GitHub';
  h.node('new-name').handlers.input();
  assert.equal(h.node('new-name')['aria-invalid'], undefined);
  h.node('new-username').value = 'alex@example.com';
  h.node('new-password').value = 'StrongPass!123';
  h.node('new-uri').value = 'https://github.com';
  await h.node('btn-save-login').handlers.click();
  assert.equal(h.nativeCalls.some(c => c.command === 'create_login'), true);
  for (const id of ['new-name', 'new-username', 'new-password', 'new-uri']) {
    assert.equal(h.node(id).value, '', id);
  }
});

test('background keeps pending save entry on write failure so retry succeeds', async () => {
  const h = await backgroundHarness();
  assert.equal((await h.send({ type: 'bw:form_submitted', url: h.sender.url, password: 'synthetic' })).ok, true);
  let failOnce = true;
  const origPost = h.port.postMessage.bind(h.port);
  h.port.postMessage = request => {
    if (request.type === 'create_login' && failOnce) {
      failOnce = false;
      h.nativeCalls.push(request);
      queueMicrotask(() => h.port.onMessage.listener({ id: request.id, ok: false, message: '桌面端已取消' }));
      return;
    }
    origPost(request);
  };
  const first = await h.send({ type: 'bw:confirm_save_banner' });
  assert.equal(first.ok, false);
  const retry = await h.send({ type: 'bw:confirm_save_banner' });
  assert.equal(retry.ok, true);
});

test('background surfaces shortcut and context-menu errors via inline toast or toolbar badge', async () => {
  const h = await backgroundHarness();
  let badgeText = '';
  h.browser.action.setBadgeText = async ({ text }) => { badgeText = text; };
  h.browser.tabs.sendMessage = async (tabId, message) => {
    h.deliveries.push({ tabId, message });
    if (message.type === 'bw:show_toast') return { ok: true };
    return { ok: false };
  };
  await h.browser.contextMenus.onClicked.listener({ menuItemId: 'bw-generate-fill' }, { id: 7, url: 'file:///private' });
  assert.ok(h.deliveries.some(d => d.message.type === 'bw:show_toast' && d.message.isError));

  h.browser.tabs.sendMessage = async () => { throw new Error('no content script'); };
  await h.browser.contextMenus.onClicked.listener({ menuItemId: 'bw-generate-fill' }, { id: 7, url: 'file:///private' });
  assert.equal(badgeText, '!');
});

test('loopback HTTP origins are allowed for autofill while non-loopback HTTP remains blocked', async () => {
  const allowedLoopback = [
    { hostname: 'localhost', port: '', url: 'http://localhost/login', origin: 'http://localhost' },
    { hostname: 'localhost', port: '3000', url: 'http://localhost:3000/login', origin: 'http://localhost:3000' },
    { hostname: '127.0.0.1', port: '8080', url: 'http://127.0.0.1:8080/login', origin: 'http://127.0.0.1:8080' },
    { hostname: '[::1]', port: '5173', url: 'http://[::1]:5173/login', origin: 'http://[::1]:5173' },
  ];
  const blockedHttp = [
    { hostname: 'good.example', port: '', url: 'http://good.example/login', origin: 'http://good.example' },
    { hostname: 'localhost.evil.example', port: '', url: 'http://localhost.evil.example/login', origin: 'http://localhost.evil.example' },
    { hostname: '127.0.0.2', port: '', url: 'http://127.0.0.2/login', origin: 'http://127.0.0.2' },
  ];

  // Content script checks
  for (const target of allowedLoopback) {
    const h = contentHarness({ protocol: 'http:', hostname: target.hostname, port: target.port });
    assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: target.origin, password: 'synthetic' }).ok, true, target.url);
    assert.equal(h.field.value, 'synthetic', target.url);
  }
  for (const target of blockedHttp) {
    const h = contentHarness({ protocol: 'http:', hostname: target.hostname, port: target.port });
    assert.equal(h.send({ type: 'bw:fill_generated_password', expectedOrigin: target.origin, password: 'synthetic' }).error, 'unsafePage', target.url);
    assert.equal(h.field.value, '', target.url);
  }

  // Background script checks
  for (const target of allowedLoopback) {
    const h = await backgroundHarness();
    const res = await h.send({ type: 'bw:fill_item', itemId: 'synthetic', tabId: 7, tabUrl: target.url }, h.popup);
    assert.equal(res.ok, true, target.url);
    assert.equal(h.deliveries[0].message.expectedOrigin, target.origin);
  }
  for (const url of [...blockedHttp.map(t => t.url), 'http://user@localhost/login']) {
    const h = await backgroundHarness();
    const res = await h.send({ type: 'bw:fill_item', itemId: 'synthetic', tabId: 7, tabUrl: url }, h.popup);
    assert.equal(res.ok, false, url);
    assert.equal(h.deliveries.length, 0, url);
  }

  // Popup checks
  for (const target of allowedLoopback) {
    const h = await popupHarness({
      url: target.url,
      pageOptions: { protocol: 'http:', hostname: target.hostname, port: target.port },
    });
    assert.equal(h.node('btn-gen-fill').disabled, false, target.url);
    await h.fill();
    assert.equal(h.page.field.value, 'synthetic-generated', target.url);
  }
  for (const target of blockedHttp) {
    const h = await popupHarness({
      url: target.url,
      pageOptions: { protocol: 'http:', hostname: target.hostname, port: target.port },
    });
    assert.equal(h.node('btn-gen-fill').disabled, true, target.url);
    await h.fill();
    assert.equal(h.page.field.value, '', target.url);
  }
});

test('background auto-copies TOTP on fill only when enabled and session stays current', async () => {
  // Enabled + item has TOTP -> copies TOTP and reports totpCopied: true
  const h = await backgroundHarness();
  h.browser.storage = { local: { get: async () => ({ autoCopyTotp: true }) } };
  const res = await h.send({ type: 'bw:fill_item', itemId: 'synthetic' });
  assert.equal(res.ok, true);
  assert.equal(res.data.totpCopied, true);
  const copyCall = h.nativeCalls.find(r => r.type === 'copy_clipboard');
  assert.ok(copyCall);
  assert.equal(copyCall.payload.text, '123456');

  // Enabled + item has no TOTP -> never calls copy_clipboard
  const hNoTotp = await backgroundHarness();
  hNoTotp.browser.storage = { local: { get: async () => ({ autoCopyTotp: true }) } };
  hNoTotp.port.responseFor = req => req.type === 'get_credentials'
    ? { username: 'u', password: 'p' } : undefined;
  const resNoTotp = await hNoTotp.send({ type: 'bw:fill_item', itemId: 'synthetic' });
  assert.equal(resNoTotp.ok, true);
  assert.equal(resNoTotp.data.totpCopied, false);
  assert.equal(hNoTotp.nativeCalls.some(r => r.type === 'copy_clipboard'), false);

  // Enabled + session changes during copy_clipboard -> returns sessionChanged
  const hSwitched = await backgroundHarness();
  hSwitched.browser.storage = { local: { get: async () => ({ autoCopyTotp: true }) } };
  hSwitched.port.beforeReply = req => {
    if (req.type === 'copy_clipboard') {
      hSwitched.context.applyBridgeState({ accountId: 'synthetic-two' });
    }
  };
  const resSwitched = await hSwitched.send({ type: 'bw:fill_item', itemId: 'synthetic' });
  assert.equal(resSwitched.ok, false);
  assert.equal(resSwitched.error, 'sessionChanged');
});

test('popup conditionally renders TOTP copy button only for items with TOTP and persists auto-copy toggle', async () => {
  const storageData = { autoCopyTotp: true };
  const h = await popupHarness({ storageData });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.node('pref-auto-copy-totp').checked, true);

  h.node('pref-auto-copy-totp').checked = false;
  await h.node('pref-auto-copy-totp').handlers.change();
  assert.equal(storageData.autoCopyTotp, false);

  h.state(popupUnlocked);
  h.browser.runtime.sendMessage = async (msg) => {
    if (msg.command === 'query_logins') {
      return {
        ok: true,
        data: {
          tabMatches: [],
          results: [
            { id: 'with-totp', name: 'With TOTP', username: 'alice', hasTotp: true },
            { id: 'no-totp', name: 'Without TOTP', username: 'bob', hasTotp: false },
            { id: 'legacy', name: 'Legacy Item', username: 'carol' },
          ],
        },
      };
    }
    return { ok: true };
  };
  await h.context.refreshVaultList();
  const rows = h.node('list-results').children;
  assert.equal(rows.length, 3);
  const buttonTitles = row => row.children[2].children.map(btn => btn.title);
  assert.ok(buttonTitles(rows[0]).includes('复制 TOTP 动态验证码'));
  assert.equal(buttonTitles(rows[1]).includes('复制 TOTP 动态验证码'), false);
  assert.equal(buttonTitles(rows[2]).includes('复制 TOTP 动态验证码'), false);
});

test('popup.html wraps offline, locked, and unlocked views inside a single <main> landmark', () => {
  const mainMatches = popupHtml.match(/<main\b[^>]*>[\s\S]*<\/main>/g) || [];
  assert.equal(mainMatches.length, 1);
  const mainContent = mainMatches[0];
  assert.ok(mainContent.includes('id="view-offline"'));
  assert.ok(mainContent.includes('id="view-locked"'));
  assert.ok(mainContent.includes('id="view-unlocked"'));
});


