// Honeypot Live
//  reads the JSON my server pushes every 5 minutes and fills in the page.
//
// SECURITY NOTE: everything in these files came from attackers (passwords, commands, usernames).
// So text only ever goes in with textContent, never innerHTML. That way if a bot "types"
// <script> as a password, it just shows up as text instead of running on my site.

// the server force-pushes 3 files to the "data" branch of the repo
const DATA = 'https://raw.githubusercontent.com/saarimali11/honeypot-live/data/';

//  small helpers 

// make an element with optional class and text (text is always safe, see note above)
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// 17262 -> "17,262"
const fmt = n => Number(n).toLocaleString('en-US');

// get one of the JSON files. the ?t= part stops the browser using an old cached copy
async function load(name) {
  const res = await fetch(DATA + name + '?t=' + Date.now());
  if (!res.ok) throw new Error(name + ' ' + res.status);
  return res.json();
}

// fill an <ol class="bars"> from a list of [label, count] pairs
function bars(id, rows, nameOf = r => r[0], countOf = r => r[1]) {
  const list = document.getElementById(id);
  list.replaceChildren();
  const max = Math.max(...rows.map(countOf), 1);
  for (const r of rows) {
    const li = el('li');
    li.append(el('span', 'name', nameOf(r)), el('span', 'count', fmt(countOf(r))));
    const bar = el('span', 'bar'), fill = el('i');
    fill.style.width = (countOf(r) / max * 100) + '%';
    bar.append(fill);
    li.append(bar);
    list.append(li);
  }
}

// readable names for the attack types from collector/label.py
const KINDS = {
  recon: 'Looked around the system',
  brute_force: 'Guessed passwords',
  scan: 'Knocked and left',
  malware_drop: 'Tried to download malware',
  honeypot_check: 'Checked if it was a trap',
  miner: 'Tried to mine crypto',
};

// "2 minutes ago" style text for the last update
function ago(iso) {
  const mins = Math.round((Date.now() - new Date(iso)) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return mins + ' min ago';
  return Math.round(mins / 60) + ' h ago';
}

//  stats section 

function showStats(s) {
  document.getElementById('updated').textContent = 'live · updated ' + ago(s.updated);
  document.getElementById('n-sessions').textContent = fmt(s.sessions);
  document.getElementById('n-attackers').textContent = fmt(s.attackers);
  document.getElementById('n-loggedin').textContent = fmt(s.logged_in);
  const days = (Date.now() - new Date(s.first_attack)) / 86400000;
  document.getElementById('n-days').textContent = days.toFixed(1);

  bars('passwords', s.top_passwords, r => r[0] === '' ? '(blank)' : r[0]);
  bars('kinds', s.kinds, r => KINDS[r[0]] || r[0]);
  // techniques come as [id, name, count]
  bars('techniques', s.techniques, r => r[0] + '  ' + r[1], r => r[2]);
  bars('countries', s.countries);

  // attacks per day as columns
  const box = document.getElementById('days');
  box.replaceChildren();
  const max = Math.max(...s.per_day.map(d => d[1]), 1);
  for (const [day, n] of s.per_day) {
    const col = el('div');
    const bar = el('i');
    bar.style.height = (n / max * 100) + '%';
    bar.title = fmt(n) + ' attacks';
    col.append(el('span', '', fmt(n)), bar, el('span', '', day.slice(5)));  // "12-24"
    box.append(col);
  }
}

//  start 

async function refresh() {
  try {
    // load both at the same time instead of one after the other
    const [stats, attacks] = await Promise.all([load('stats.json'), load('attacks.json')]);
    showStats(stats);
    Globe.update(attacks);
    Feed.update(attacks);
  } catch (err) {
    document.getElementById('updated').textContent = 'could not reach the live data, try again in a bit';
    console.error(err);
  }
}

refresh();
setInterval(refresh, 5 * 60 * 1000);  // the server updates every 5 min, so the page does too