const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('mvg/picker.js', 'utf8');
const header = source.split('\n').filter(line => line.startsWith('const names =') ||
  line.startsWith('const countryName =') || line.startsWith('const countryCollator =')).join('\n');
const choices = source.slice(source.indexOf('function choices('), source.indexOf('async function fill('));
const select = {
  values: [],
  replaceChildren(option) { this.values = [option]; },
  add(option) { this.values.push(option); }
};
function Option(text, value) { this.text = text; this.value = value; this.disabled = false; }
// An unavailable current selection must still be alphabetically placed; a
// selected US option should not disturb any of the other countries.
vm.runInNewContext(header + choices + '\nchoices(select, ["US","GB","DE","AU","AT"], "CA")', {select, Option});
assert.deepEqual(select.values.map(x => x.text), [
  'Choose a country', 'Australia', 'Austria', 'Canada (unavailable)',
  'Germany', 'United Kingdom', 'United States'
]);
assert.equal(select.values[3].disabled, true);
assert.equal(select.value, 'CA');
assert.ok(!fs.readFileSync('mvg/picker.html','utf8').includes('name="city"'));

// Exercise password login, a failed attempt, and logout through the actual UI.
async function testPasswordPanel() {
  const elements = new Map();
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, {
      hidden: false, textContent: '', handlers: {}, fields: {},
      addEventListener(name, fn) { this.handlers[name] = fn; },
      querySelector() { return this.submit ||= {disabled: false}; },
      reset() { this.fields = {}; }
    });
    return elements.get(id);
  };
  let signedIn = false;
  const calls = [];
  const response = (ok, data) => ({ok, status: ok ? 200 : 403, json: async () => data});
  const ctx = vm.createContext({
    document: {getElementById}, window: {location: {hash: ''}},
    Intl, Map, Set, Option, FormData: function(form) { return Object.entries(form.fields); },
    fetch: async (path, opts) => {
      const op = path.split('/').at(-1);
      const body = JSON.parse(opts.body);
      calls.push([op, body]);
      if (op === 'devices') return signedIn
        ? response(true, {devices: []}) : response(false, {error: 'Sign in with your picker password.'});
      if (op === 'login') {
        if (body.password !== 'shared-password') return response(false, {error: 'Invalid picker password.'});
        signedIn = true;
      }
      if (op === 'logout') signedIn = false;
      return response(true, {});
    }
  });
  vm.runInContext(source.slice(0, source.lastIndexOf('launch().then(')), ctx);
  await vm.runInContext('update()', ctx);
  assert.equal(getElementById('login').hidden, false);
  assert.equal(getElementById('dashboard').hidden, true);
  const form = getElementById('login-form');
  form.fields = {password: 'wrong-password'};
  await form.handlers.submit({preventDefault() {}, currentTarget: form});
  assert.equal(getElementById('notice').textContent, 'Invalid picker password.');
  form.fields = {password: 'shared-password'};
  await form.handlers.submit({preventDefault() {}, currentTarget: form});
  assert.equal(getElementById('dashboard').hidden, false);
  assert.equal(getElementById('login').hidden, true);
  assert.equal(getElementById('logout-button').hidden, false);
  assert.deepEqual(form.fields, {});
  await getElementById('logout-button').handlers.click();
  assert.equal(getElementById('login').hidden, false);
  assert.equal(getElementById('dashboard').hidden, true);
  assert.equal(getElementById('logout-button').hidden, true);
  assert.deepEqual(calls.map(([op]) => op), ['devices','login','login','devices','logout']);
}
testPasswordPanel().catch(error => {console.error(error); process.exitCode = 1;});


async function testCompactCards() {
  const dom = new Map();
  const node = id => {
    if (!dom.has(id)) dom.set(id, {hidden: false, textContent: '', handlers: {},
      addEventListener(name, fn) { this.handlers[name] = fn; }});
    return dom.get(id);
  };
  const heading = {textContent: '', clientWidth: 372, scrollWidth: 270,
    style: {removeProperty(name) { delete this.fontSize; }}};
  const status = {textContent: '', dataset: {}};
  const current = {textContent: ''};
  const connect = {disabled: false}, disconnect = {disabled: false};
  const error = {textContent: ''};
  const form = {elements: {country: {value: 'PK', selectedOptions: [{}]}},
    querySelector(selector) { return selector === '.primary' ? connect : disconnect; }};
  const card = {querySelector(selector) { return ({h2: heading, form, '.badge': status,
    '.current': current, '.error': error})[selector]; }};
  const device = {id: '2', name: "Waqaar's iPhone 18 Pro Max", target: {country: 'PK'},
    live: false, active: false, exit: '', busy: false};
  let admin = false;
  const ctx = vm.createContext({document: {getElementById: node}, window: {location: {hash: ''}},
    Intl, Map, Set, Option, getComputedStyle: () => ({fontSize: '17px'}),
    fetch: async () => ({ok: true, json: async () =>
      ({admin, devices: [device]})})});
  vm.runInContext(source.slice(0, source.lastIndexOf('launch().then(')), ctx);
  ctx.testCard = card;
  vm.runInContext("cards.set('2', testCard)", ctx);
  await vm.runInContext('update()', ctx);
  assert.equal(node('summary').textContent, '1 device');
  admin = true;
  await vm.runInContext('update()', ctx);
  assert.equal(node('summary').textContent, '1 device · Admin');
  assert.equal(heading.textContent, device.name);
  assert.equal(status.textContent, 'Disconnected');
  assert.equal(status.dataset.state, 'disconnected');
  assert.equal(current.textContent, 'No active VPN exit');
  assert.equal(disconnect.disabled, true);
  assert.equal(connect.disabled, false);
  device.active = device.live = true;
  device.exit = '192.0.2.50';
  await vm.runInContext('update()', ctx);
  assert.equal(status.dataset.state, 'connected');
  assert.equal(current.textContent, 'Pakistan · 192.0.2.50');
  assert.equal(disconnect.disabled, false);
  device.live = false;
  device.exit = '';
  await vm.runInContext('update()', ctx);
  assert.equal(status.textContent, 'Connecting');
  assert.equal(current.textContent, 'Pakistan');
  heading.clientWidth = 270;
  heading.scrollWidth = 300;
  ctx.testHeading = heading;
  vm.runInContext('fitDeviceName(testHeading)', ctx);
  assert.equal(heading.style.fontSize, '15.3px');
}
testCompactCards().catch(error => {console.error(error); process.exitCode = 1;});
