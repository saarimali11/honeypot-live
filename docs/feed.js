 // Feed 
 // the newest attacks as a list, and a terminal that replays what a bot typed.
// app.js calls Feed.update(attacks) every time new data comes in.
//
// Same rule as app.js: commands came from attackers, so they only ever go in with textContent.

const Feed = (() => {
  const SHOW = 30;          // how many rows in the list
  const TYPE_MS = 18;       // typing speed in the replay, per character
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

  const list = document.getElementById('feed-list');
  const term = document.getElementById('term');
  const info = document.getElementById('term-info');
  const onlyCmds = document.getElementById('only-cmds');

  let attacks = [];
  let picked = null;        // the attack being replayed
  let typing = null;        // timer for the typing effect, so a new pick can stop the old one

  // same helper as app.js
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  // short labels for the list (KINDS in app.js has the long ones)
  const SHORT = {
    recon: 'recon', brute_force: 'brute force', scan: 'scan',
    malware_drop: 'malware', honeypot_check: 'trap check', miner: 'miner',
  };

  // "2026-12-28T15:46:09Z" -> "15:46"
  const clock = iso => iso ? iso.slice(11, 16) : '--:--';

  function update(data) {
    attacks = data;
    render();
    // first load: replay the newest attack that actually typed something
    if (!picked) {
      const first = attacks.find(a => a.commands.length);
      if (first) replay(first);
    }
  }

  function render() {
    const rows = (onlyCmds.checked ? attacks.filter(a => a.commands.length) : attacks).slice(0, SHOW);
    list.replaceChildren();
    for (const a of rows) {
      const row = el('button', 'row' + (a === picked ? ' on' : ''));
      row.type = 'button';
      row.append(
        el('span', 't', clock(a.time)),
        el('span', 'cc', a.code || '??'),
        el('span', 'ip', a.ip),
        el('span', 'kind k-' + a.kind, SHORT[a.kind] || a.kind),
        el('span', 'n', a.commands.length ? a.commands.length + ' cmd' : ''),
      );
      row.addEventListener('click', () => { replay(a); render(); });
      list.append(row);
    }
  }

  // play one session back in the fake terminal
  function replay(a) {
    picked = a;
    clearTimeout(typing);

    // header: where it came from and what it did
    info.replaceChildren(
      el('span', '', `${a.ip} · ${a.country || 'unknown'} · ${a.time ? a.time.slice(0, 16).replace('T', ' ') + ' UTC' : ''}`),
      el('span', '', `${a.tries} login ${a.tries === 1 ? 'try' : 'tries'} · ${a.logged_in ? 'got in' : 'locked out'}`),
      el('span', 'techs', a.techniques.join('  ')),
            el('p', 'goal', Explain.goal(a)), // plain summary from explain.js
    );

    term.replaceChildren();
    const prompt = 'root@srv-db04:~# '; // the fake hostname my trap pretends to be

    if (!a.commands.length) {
      term.append(el('div', 'dim', a.logged_in ? '(logged in, then left without typing anything)' : '(never got past the password)'));
      return;
    }

    // type each command out one character at a time, like watching it live
    let line = 0, char = 0, current = null;
    function step() {
      if (line >= a.commands.length) {
        term.append(el('div', 'dim', '-- session ended --'));
        return;
      }
      const cmd = a.commands[line];
      if (!current) {
        current = el('div', 'cmd');
        current.append(el('span', 'ps', prompt), el('span'));
        term.append(current);
      }
      if (still) char = cmd.length; // no animation if the visitor asked for less motion
      else char++;
      current.lastChild.textContent = cmd.slice(0, char);
      term.scrollTop = term.scrollHeight;
            if (char >= cmd.length) {
        // finished typing this command, so add a note under it saying what it does
        const why = Explain.line(cmd);
        if (why) term.append(el('div', 'why', '# ' + why));
        line++; char = 0; current = null;
        typing = setTimeout(step, still ? 0 : 500);
      }
      else typing = setTimeout(step, TYPE_MS);
    }
    step();
  }

  onlyCmds.addEventListener('change', render);

  return { update };
})();