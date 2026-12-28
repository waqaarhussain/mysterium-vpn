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
