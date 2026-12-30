const byId = id => document.getElementById(id);
const cards = new Map();
const nameObserver = typeof ResizeObserver === 'function'
  ? new ResizeObserver(entries => { for (const entry of entries) fitDeviceName(entry.target); })
  : null;
// Display and sort the same English names everywhere, regardless of device locale.
const names = new Intl.DisplayNames(['en-GB'], {type: 'region'});
const countryName = country => names.of(country) || country;
const countryCollator = new Intl.Collator('en-GB', {sensitivity: 'base'});
let polling = null;
let authBusy = false;
let signedIn = false;
let authGeneration = 0;

async function api(operation, payload = {}) {
  const response = await fetch('/picker/api/' + operation, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
  });
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data.error), {status: response.status});
  return data;
}

function show(id) {
  for (const page of ['login', 'dashboard']) byId(page).hidden = id !== page;
}

function clearCards() {
  for (const card of cards.values()) {
    if (nameObserver) nameObserver.unobserve(card.querySelector('h2'));
    card.remove();
  }
  cards.clear();
}

function showLogin(message = '') {
  signedIn = false;
  clearCards();
  byId('logout-button').hidden = true;
  show('login');
  byId('notice').textContent = message;
}

function choices(select, values, current) {
  select.replaceChildren(new Option('Choose a country', ''));
  const available = new Set(values);
  const entries = [...available];
  if (current && !available.has(current)) entries.push(current);
  // Sort by the exact visible name before adding every option, including a
  // previously selected but now unavailable country. Only the placeholder is first.
  entries.sort((a, b) => countryCollator.compare(countryName(a), countryName(b)) || a.localeCompare(b));
  for (const value of entries) {
    const option = new Option(countryName(value) + (available.has(value) ? '' : ' (unavailable)'), value);
    option.disabled = !available.has(value);
    select.add(option);
  }
  select.value = current || '';
}

async function fill(form, target) {
  const revision = (form.revision || 0) + 1;
  form.revision = revision;
  const submit = form.querySelector('.primary');
  submit.disabled = true;
  form.loading = true;
  try {
    const result = await api('locations', {});
    if (form.revision !== revision) return;
    choices(form.elements.country, result.values, target.country);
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
  const {country} = form.elements;
  form.querySelector('.primary').disabled = Boolean(form.loading || form.device.busy ||
    !country.value || country.selectedOptions[0]?.disabled);
  form.querySelector('.disconnect').disabled = form.device.busy || !form.device.active;
}

// Give the device name the full card width, shrinking unusually long names
// only as far as readable. Extremely long names can scroll on a single line.
function fitDeviceName(heading) {
  if (!heading.clientWidth) return;
  heading.style.removeProperty('font-size');
  if (heading.scrollWidth <= heading.clientWidth) return;
  const size = parseFloat(getComputedStyle(heading).fontSize);
  const fitted = Math.max(11, Math.floor(10 * size * heading.clientWidth / heading.scrollWidth) / 10);
  heading.style.fontSize = fitted + 'px';
}

function makeCard(device) {
  const card = byId('card').content.firstElementChild.cloneNode(true);
  const form = card.querySelector('form');
  form.device = device;
  form.elements.country.addEventListener('change', () => updateButtons(form));
  form.addEventListener('submit', event => {
    event.preventDefault();
    change(form, 'connect');
  });
  form.querySelector('.disconnect').addEventListener('click', () => change(form, 'disconnect'));
  byId('devices').append(card);
  if (nameObserver) nameObserver.observe(card.querySelector('h2'));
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
    await api(action, {device: form.device.id, country: form.elements.country.value});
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
  const heading = card.querySelector('h2');
  if (heading.textContent !== device.name) {
    heading.textContent = device.name;
    heading.title = device.name;
    fitDeviceName(heading);
  }
  form.hidden = Boolean(device.needs_setup);
  if (device.needs_setup) {
    card.querySelector('.badge').textContent = 'Setup needed';
    card.querySelector('.badge').dataset.state = 'setup';
    card.querySelector('.current').textContent = 'This device needs a picker profile.';
    card.pendingSetup = true;
    return;
  }
  if (card.pendingSetup) {
    card.pendingSetup = false;
    fill(form, device.target);
  }
  const current = card.querySelector('.current');
  current.textContent = device.live
    ? [countryName(device.target.country), device.exit].filter(Boolean).join(' · ')
    : device.active || device.busy ? countryName(device.target.country) : 'No active VPN exit';
  current.title = current.textContent;
  const badge = card.querySelector('.badge');
  const state = device.busy ? 'Switching' : device.live ? 'Connected' : device.active ? 'Connecting' : 'Disconnected';
  badge.textContent = state;
  badge.dataset.state = state.toLowerCase();
  if (device.error !== undefined) card.querySelector('.error').textContent = device.error;
  updateButtons(form);
}

async function update() {
  const generation = authGeneration;
  if (polling === generation || authBusy) return;
  polling = generation;
  try {
    const data = await api('devices');
    // An earlier poll must not restore a dashboard after logout or login.
    if (generation !== authGeneration) return;
    signedIn = true;
    byId('logout-button').hidden = false;
    for (const [id, card] of cards) {
      if (!data.devices.some(device => device.id === id)) {
        if (nameObserver) nameObserver.unobserve(card.querySelector('h2'));
        card.remove();
        cards.delete(id);
      }
    }
    byId('summary').textContent = data.devices.length + (data.devices.length === 1 ? ' device' : ' devices') + (data.admin ? ' · Admin' : '');
    byId('dashboard-header').hidden = false;
    show('dashboard');
    for (const device of data.devices) render(device);
    byId('notice').textContent = '';
    return true;
  } catch (error) {
    if (generation !== authGeneration) return;
    if (error.status === 403) {
      showLogin(error.message === 'Sign in with your picker password.' ? '' : error.message);
    } else {
      byId('notice').textContent = error.message;
    }
  } finally {
    if (polling === generation) polling = null;
  }
}

byId('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (authBusy) return;
  authBusy = true;
  authGeneration++;
  const form = event.currentTarget;
  const submit = form.querySelector('button');
  submit.disabled = true;
  byId('notice').textContent = '';
  try {
    await api('login', Object.fromEntries(new FormData(form)));
    form.reset();
    signedIn = true;
  } catch (error) {
    showLogin(error.message);
  } finally {
    authBusy = false;
    submit.disabled = false;
  }
  if (signedIn) await update();
});

byId('logout-button').addEventListener('click', async () => {
  if (authBusy) return;
  authBusy = true;
  authGeneration++;
  const button = byId('logout-button');
  button.disabled = true;
  try {
    await api('logout');
    showLogin();
  } catch (error) {
    if (error.status === 403) showLogin(error.message);
    else byId('notice').textContent = error.message;
  } finally {
    authBusy = false;
    button.disabled = false;
  }
});

async function launch() {
  // Discard obsolete pairing tokens from bookmarked URLs; never redeem them.
  if (window.location.hash.startsWith('#pair=')) {
    history.replaceState(null, '', window.location.pathname + window.location.search);
  }
  await update();
}
launch().then(() => setInterval(() => { if (signedIn) update(); }, 4500));
