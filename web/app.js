// reads results/matrix.json and says, in plain words, what each tool got out of each box.
import { stage } from './box.js';

// every name on screen carries a plain line saying what it is
const BOXES = [
  ['L1', 'scrambled', 'the code is jumbled up'],
  ['L2', 'hides if watched', 'quits when someone studies it'],
  ['L3', 'hidden powers', 'no list of what it can do'],
  ['L4', 'missing first page', 'first steps moved elsewhere'],
  ['L5', 'borrowed costume', 'runs inside an innocent app'],
  ['UPX', 'UPX', 'popular free box maker'],
  ['MPRESS', 'MPRESS', 'another free box maker'],
  ['PETITE', 'Petite', 'a small, old free box maker'],
];
const TOOLS = [
  ['oepdump', 'oepdump', 'mine. waits for the file to unlock itself'],
  ['pe-sieve', 'pe-sieve', 'free. spots what changed while it ran'],
  ['mal_unpack', 'mal_unpack', 'free. runs the file and grabs what appears'],
  ['unipacker+wx', 'unipacker, tuned', 'pretend computer, after i adjusted it'],
  ['unipacker', 'unipacker', 'runs the file on a pretend computer'],
  ['upx-d', 'upx -d', "UPX's own undo. only opens UPX boxes"],
];
// not tools: two checks that the scoring itself can be trusted
const CHECKS = [
  ['oracle', 'answer key', 'we hand it the secret and the start point'],
  ['null', 'do nothing', 'hands the locked file straight back'],
];
const PARTS = [
  ['code', 'its instructions', 'what the program says to do'],
  ['start', 'where it starts', 'the first instruction to run'],
  ['list', 'what it can do', 'its list of requests to windows'],
];
const MODE = {
  live: 'tested on a real windows pc.',
  emulated: 'this run used a pretend computer, not a real one.',
  static: 'the tool only read the file. nothing ran.',
  'dynamic-wine': 'tested on an imitation of windows, not a real pc.',
};
// verdict -> [headline, what happened, one way round]
const SAY = {
  recovered: ['it got everything out.', 'every part matches the original program.', ''],
  'oep-unrecovered': ['it read the program, but not where it starts.', "the instructions are readable. the tool can't tell which one runs first.", 'find the first instruction by hand and begin there.'],
  'imports-unrecovered': ['almost. one thing is still hidden.', 'this box hides what the program can do, and the tool never worked it out.', 'let the program run, then copy that list out of its memory.'],
  'oep-bytes-stolen': ['almost. the first steps are missing.', 'this box moved the first steps somewhere else, and they stayed there.', 'follow where the start now points and put the steps back.'],
  'dumped-too-early': ['it looked too soon.', 'it saved a copy before the program had unlocked itself.', 'wait for the program to unlock itself, then save the copy.'],
  'no-dump': ['nothing came out.', 'it finished without saving a file.', "try a tool that can open boxes it hasn't seen before."],
};
const OTHER = ['it did not get through.', 'the run ended before anything could be saved.', 'check the locked file still runs, then try again.'];
const EXPECTED = {
  'pe-sieve': "that's expected: pe-sieve looks for code that changed. it never searches for the starting point.",
  mal_unpack: "that's expected: mal_unpack looks for code that changed. it never searches for the starting point.",
  'upx-d': "that's expected: upx -d only opens boxes made by UPX.",
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const find = (list, id) => list.find((x) => x[0] === id);

let data, scene, pick = { t: 'unipacker+wx', b: 'L3' };

/** one tool on one box, over all its test programs. null when never tried. */
function summary(t, b) {
  const rows = data.rows.filter((r) => r.tool === t && r.layer === b);
  if (!rows.length) return null;
  const won = rows.filter((r) => r.verdict === 'recovered').length;
  // the most common failure speaks for the cell
  const count = (v) => rows.filter((r) => r.verdict === v).length;
  const failed = rows.filter((r) => r.verdict !== 'recovered').sort((a, c) => count(c.verdict) - count(a.verdict));
  const row = failed[0] || rows[0], s = row.score || {}, ok = row.verdict === 'recovered';
  const code = ok || s.text_match >= 0.5;
  const parts = { code, start: ok || !!(code && s.oep_ok && s.oep_bytes_ok !== false), list: ok || !!(code && s.imports >= 0.9) };
  return { won, ran: rows.length, opened: won === rows.length, verdict: row.verdict, mode: row.mode, parts };
}

const word = (s) => (!s ? 'not tried' : s.opened ? 'opened' : 'still shut');
const state = (s) => (!s ? 'untried' : s.opened ? 'opened' : 'shut');
const score = (t) => {
  const all = BOXES.map(([b]) => summary(t, b)).filter(Boolean);
  return `${all.filter((s) => s.opened).length} of ${all.length}`;
};

// a small box for the belt: lid floating when opened
const cube = (st) => `<svg class="cube ${st}" viewBox="0 0 64 62" aria-hidden="true">
  <g class="body"><path d="M32 22 58 35 32 48 6 35z"/><path d="M6 35 32 48v12L6 47z"/><path d="M58 35 32 48v12l26-13z"/></g>
  <path class="lid" d="M32 ${st === 'opened' ? 1 : 14} 58 ${st === 'opened' ? 14 : 27} 32 ${st === 'opened' ? 27 : 40} 6 ${st === 'opened' ? 14 : 27}z"/></svg>`;

function lists() {
  const tools = TOOLS.filter(([t]) => data.rows.some((r) => r.tool === t));
  $('toollist').innerHTML = tools.map(([t, name, what]) =>
    `<li><button type="button" data-t="${t}" aria-pressed="${t === pick.t}"><b translate="no">${esc(name)}</b><i>${score(t)}</i><span>${esc(what)}</span></button></li>`).join('');
  $('belt').innerHTML = BOXES.map(([b, name, what]) => {
    const s = summary(pick.t, b);
    return `<li><button type="button" data-b="${b}" aria-pressed="${b === pick.b}">${cube(state(s))}<b>${esc(name)}</b><span>${esc(what)}</span><i class="${state(s)}">${word(s)}</i></button></li>`;
  }).join('');
}

function table() {
  const row = ([t, name, what]) => {
    const modes = [...new Set(data.rows.filter((r) => r.tool === t).map((r) => r.mode))];
    const how = { live: 'real windows pc', emulated: 'pretend computer', static: 'file only', 'dynamic-wine': 'windows imitation' };
    return `<tr><th scope="row"><b translate="no">${esc(name)}</b><span>${esc(what)}</span><em>${modes.map((m) => esc(how[m] || m)).join(', ')}</em></th>${BOXES.map(([b]) => {
      const s = summary(t, b);
      return s ? `<td><button type="button" class="${state(s)}" data-t="${t}" data-b="${b}" aria-label="${esc(name)} on ${b}: ${word(s)}">${word(s)}</button></td>` : '<td><span class="untried">not tried</span></td>';
    }).join('')}</tr>`;
  };
  const has = (list) => list.filter(([t]) => data.rows.some((r) => r.tool === t));
  $('table').innerHTML = `<thead><tr><td></td>${BOXES.map(([b, name, what]) => `<th scope="col"><b>${esc(name)}</b><span>${esc(what)}</span></th>`).join('')}</tr></thead>
    <tbody>${has(TOOLS).map(row).join('')}</tbody>
    <tbody class="checks"><tr><th colspan="${BOXES.length + 1}" scope="rowgroup">two checks that the scoring can be trusted</th></tr>${has(CHECKS).map(row).join('')}</tbody>`;
}

function show(moved) {
  const s = summary(pick.t, pick.b), [, tool, what] = find([...TOOLS, ...CHECKS], pick.t), [, box] = find(BOXES, pick.b);
  lists();
  $('current').innerHTML = `<b translate="no">${esc(tool)}</b><span>${esc(what)}</span>`;
  const [head, sentence, next] = !s ? ['not tried yet.', `${tool} was never run on the "${box}" box.`, 'pick another box or another tool.'] : SAY[s.verdict] || OTHER;
  const expected = s && !s.opened && (pick.t === 'upx-d' ? s.verdict === 'no-dump' : s.verdict === 'oep-unrecovered') && EXPECTED[pick.t];
  $('head').textContent = head;
  $('why').textContent = expected || sentence;
  $('next').innerHTML = next ? `<b>${s ? 'one way round' : 'try this'}</b> ${esc(next)}` : '';
  $('mode').textContent = s ? `${s.won} of ${s.ran} test programs came out of the "${box}" box whole. ${MODE[s.mode] || s.mode}` : '';
  $('parts').innerHTML = PARTS.map(([k, name, about]) => {
    const v = !s ? 'untried' : s.parts[k] ? 'found' : 'hidden';
    return `<li data-part="${k}" class="${v}"><b>${name}</b><span>${about}</span><i>${v === 'untried' ? 'not tried' : v === 'found' ? 'found' : 'still hidden'}</i></li>`;
  }).join('');
  scene?.show(s, moved);
  const on = $('belt').querySelector('[aria-pressed="true"]'), rail = $('belt');
  if (on) rail.scrollTo({ left: on.offsetLeft - rail.clientWidth / 2 + on.clientWidth / 2, behavior: 'smooth' });
}

function select(t, b, focus) {
  const moved = BOXES.findIndex((x) => x[0] === b) - BOXES.findIndex((x) => x[0] === pick.b);
  pick = { t, b };
  history.replaceState(null, '', `#${encodeURIComponent(t)}/${b}`);
  show(moved);
  if (focus) document.querySelector(focus)?.focus({ preventScroll: true });
}

document.addEventListener('click', (e) => {
  const x = e.target.closest('button[data-t], button[data-b]');
  if (!x) return;
  const { t = pick.t, b = pick.b } = x.dataset, inTable = x.closest('table'), inList = x.closest('#toollist'), folds = inList && !wide.matches;
  // the lists are redrawn on every pick: ask where x was before that, and put focus back on the same control, or on the folded list's own button
  select(t, b, folds ? '#tools summary' : inList ? `#toollist [data-t="${t}"]` : x.closest('#belt') ? `#belt [data-b="${b}"]` : null);
  if (folds) $('tools').open = false;
  if (inTable) document.querySelector('.view').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
});

// the tool list is always open on wide screens and folds away on phones
const wide = matchMedia('(min-width: 901px)');
const fold = () => { $('tools').open = wide.matches; };
wide.addEventListener('change', fold); fold();

fetch('../results/matrix.json', { cache: 'no-store' })
  .then((r) => { if (!r.ok) throw new Error(`http ${r.status}`); return r.json(); })
  .then((d) => {
    if (d.schema !== 1 || !Array.isArray(d.rows)) throw new Error('unexpected file shape');
    data = d;
    const [, t, b] = location.hash.match(/^#([^/]+)\/(\w+)$/) || [];
    const tool = [...TOOLS, ...CHECKS].find(([id]) => t === id || t === encodeURIComponent(id));
    if (tool && find(BOXES, b)) pick = { t: tool[0], b };
    const mine = BOXES.map(([x]) => summary('oepdump', x)).filter(Boolean);
    $('foot').innerHTML = mine.every((s) => s.opened && s.mode === 'live')
      ? `<b>oepdump opens all ${mine.length} on a real windows pc.</b> UPX, MPRESS and Petite each beat it at first.`
      : '';
    scene = stage($('stage'));
    table(); show(0);
    if (location.hash === '#all') $('all').scrollIntoView();
  })
  .catch((e) => {
    $('head').textContent = 'the results did not load.';
    $('why').textContent = location.protocol === 'file:' ? 'this page cannot read files from disk. run python3 -m http.server 8080 in the project folder, then open localhost:8080/web/' : `${e.message}. check your connection and reload.`;
  });
