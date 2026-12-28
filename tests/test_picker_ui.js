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
