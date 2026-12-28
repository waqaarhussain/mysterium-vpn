const byId = id => document.getElementById(id);
const cards = new Map();
const names = new Intl.DisplayNames([navigator.language], {type: 'region'});
const countryName = country => names.of(country) || country;
const countryCollator = new Intl.Collator(navigator.language, {sensitivity: 'base'});
const alphabeticCountries = values => [...values].sort((a, b) => countryCollator.compare(countryName(a), countryName(b)));
let polling = false;
let adminOpen = false;

async function api(operation, payload = {}) {
  const response = await fetch('/picker/api/' + operation, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
  });
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data.error), {status: response.status});
  return data;
}

function show(id) {
  for (const page of ['pair', 'unlock', 'dashboard']) byId(page).hidden = id !== page;
}

function choices(select, values, current, empty, display = value => value) {
  select.replaceChildren(new Option(empty, ''));
  for (const value of values) select.add(new Option(display(value), value));
  if (current && !values.includes(current)) {
    const unavailable = new Option(display(current) + ' (unavailable)', current);
    unavailable.disabled = true;
    select.add(unavailable);
  }
  select.value = current || '';
}

async function fill(form, target, citiesOnly = false) {
  const revision = (form.revision || 0) + 1;
  form.revision = revision;
  const {country, city} = form.elements;
  const submit = form.querySelector('.primary');
  submit.disabled = true;
  form.loading = true;
  try {
    if (!citiesOnly) {
      const result = await api('locations', {});
      if (form.revision !== revision) return;
      choices(country, alphabeticCountries(result.values), target.country, 'Choose a country', countryName);
    }
    choices(city, [], '', 'Any city');
    if (country.value && !country.selectedOptions[0].disabled) {
      const result = await api('locations', {country: country.value});
      if (form.revision !== revision) return;
      choices(city, result.values, target.city, 'Any city');
    }
  } catch (error) {
    if (form.revision === revision) form.closest('.device').querySelector('.error').textContent = error.message;
  } finally {
    if (form.revision === revision) {
      form.loading = false;
      updateButtons(form);
    }
  }
}

function updateButtons(form) {
  const {country, city} = form.elements;
  form.querySelector('.primary').disabled = Boolean(form.loading || form.device.busy ||
    !country.value || country.selectedOptions[0]?.disabled || city.selectedOptions[0]?.disabled);
  form.querySelector('.disconnect').disabled = form.device.busy || !form.device.active;
}

function makeCard(device) {
  const card = byId('card').content.firstElementChild.cloneNode(true);
  const form = card.querySelector('form');
  form.device = device;
  form.elements.country.addEventListener('change', () => fill(form, {}, true));
  form.elements.city.addEventListener('change', () => updateButtons(form));
  form.addEventListener('submit', event => {
    event.preventDefault();
    change(form, 'connect');
  });
  form.querySelector('.disconnect').addEventListener('click', () => change(form, 'disconnect'));
  byId('devices').append(card);
  cards.set(device.id, card);
  if (!device.needs_setup) fill(form, device.target);
  return card;
}

async function change(form, action) {
  const errorBox = form.closest('.device').querySelector('.error');
  errorBox.textContent = '';
  form.device.busy = true;
  updateButtons(form);
  try {
    await api(action, {device: form.device.id, ...Object.fromEntries(new FormData(form))});
    await update();
  } catch (error) {
    form.device.busy = false;
    updateButtons(form);
    errorBox.textContent = error.message;
  }
}

function render(device) {
  const card = cards.get(device.id) || makeCard(device);
  const form = card.querySelector('form');
  form.device = device;
  card.querySelector('h2').textContent = device.name;
  form.hidden = Boolean(device.needs_setup);
  if (device.needs_setup) {
    card.querySelector('.badge').textContent = 'Setup needed';
    card.querySelector('.current').textContent = 'This device needs a picker profile.';
    card.pendingSetup = true;
    return;
  }
  if (card.pendingSetup) {
    card.pendingSetup = false;
    fill(form, device.target);
  }
  card.querySelector('.current').textContent = [countryName(device.target.country),
    device.target.city || 'Any city', device.exit].filter(Boolean).join(' · ');
  const badge = card.querySelector('.badge');
  const state = device.busy ? 'Switching' : device.live ? 'Connected' : device.active ? 'Connecting' : 'Disconnected';
  badge.textContent = state;
  badge.dataset.state = state.toLowerCase();
  if (device.error !== undefined) card.querySelector('.error').textContent = device.error;
  updateButtons(form);
}

async function update() {
  if (polling) return;
  polling = true;
  try {
    const data = await api('devices');
    for (const [id, card] of cards) {
      if (!data.devices.some(device => device.id === id)) {
        card.remove();
        cards.delete(id);
      }
    }
    byId('heading').textContent = data.admin ? 'Manage devices' : 'VPN location';
    byId('summary').textContent = data.admin
      ? data.devices.length + (data.devices.length === 1 ? ' device' : ' devices')
      : data.devices.length ? '' : 'Use Admin to manage devices from this browser.';
    if (!adminOpen) show('dashboard');
    for (const device of data.devices) render(device);
    if (!adminOpen) byId('notice').textContent = '';
    return true;
  } catch (error) {
    if (error.status === 403 && !adminOpen) show('pair');
    else byId('notice').textContent = error.message;
  } finally {
    polling = false;
  }
}

byId('admin-button').addEventListener('click', () => {
  adminOpen = !adminOpen;
  show(adminOpen ? 'unlock' : 'dashboard');
  byId('notice').textContent = '';
  if (!adminOpen) update();
});

for (const [formId, operation] of [['pair-form', 'pair'], ['admin-form', 'admin']]) {
  byId(formId).addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    try {
      await api(operation, Object.fromEntries(new FormData(form)));
      form.reset();
      adminOpen = false;
      await update();
    } catch (error) {
      byId('notice').textContent = error.message;
    }
  });
}
async function launch() {
  const invite = /^#pair=([A-Za-z0-9_-]{32})$/.exec(window.location.hash);
  if (invite) {
    history.replaceState(null, '', window.location.pathname + window.location.search);
    try {
      await api('pair', {code: invite[1]});
    } catch (error) {
      if (!await update()) byId('notice').textContent = error.message;
      return;
    }
  }
  await update();
}
launch().then(() => setInterval(update, 4500));
