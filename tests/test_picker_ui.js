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

// Exercise the real admin panel flow starting from an already paired
// ordinary device, then pairing and unlocking from that same browser.
async function testAdminPanel() {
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
  let adminPaired = false, adminUnlocked = false;
  const calls = [];
  const ctx = vm.createContext({
    document: {getElementById}, window: {location: {hash: ''}},
    Intl, Map, Set, Option, FormData: function(form) { return Object.entries(form.fields); },
    fetch: async (path, opts) => {
      const op = path.split('/').at(-1);
      const body = JSON.parse(opts.body);
      calls.push([op, body]);
      let data = {};
      if (op === 'devices') data = {admin: adminUnlocked, admin_paired: adminPaired, devices: []};
      if (op === 'pair') {
        assert.equal(body.admin_only, true);
        assert.equal(body.code, 'admin-code');
        adminPaired = true;
      }
      if (op === 'admin') {
        assert.ok(adminPaired);
        assert.equal(body.pin, '1234');
        adminUnlocked = true;
      }
      return {ok: true, json: async () => data};
    }
  });
  vm.runInContext(source.slice(0, source.lastIndexOf('launch().then(')), ctx);
  await vm.runInContext('update()', ctx);
  getElementById('admin-button').handlers.click();
  assert.equal(getElementById('admin-pair-form').hidden, false);
  assert.equal(getElementById('admin-form').hidden, true);
  const pairing = getElementById('admin-pair-form');
  pairing.fields = {code: 'admin-code'};
  await pairing.handlers.submit({preventDefault() {}, currentTarget: pairing});
  assert.equal(getElementById('admin-pair-form').hidden, true);
  assert.equal(getElementById('admin-form').hidden, false);
  const pin = getElementById('admin-form');
  pin.fields = {pin: '1234'};
  await pin.handlers.submit({preventDefault() {}, currentTarget: pin});
  assert.equal(getElementById('dashboard').hidden, false);
  assert.equal(getElementById('admin-button').hidden, true);
  assert.deepEqual(calls.map(([op]) => op), ['devices','pair','admin','devices']);
}
testAdminPanel().catch(error => {console.error(error); process.exitCode = 1;});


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
  const ctx = vm.createContext({document: {getElementById: node}, window: {location: {hash: ''}},
    Intl, Map, Set, Option, getComputedStyle: () => ({fontSize: '17px'}),
    fetch: async () => ({ok: true, json: async () =>
      ({admin: true, admin_paired: true, devices: [device]})})});
  vm.runInContext(source.slice(0, source.lastIndexOf('launch().then(')), ctx);
  ctx.testCard = card;
  vm.runInContext("cards.set('2', testCard)", ctx);
  await vm.runInContext('update()', ctx);
  assert.equal(node('summary').textContent, '1 device');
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
