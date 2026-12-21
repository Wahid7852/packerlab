import { createPlate } from './plate3d.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const hex = (n) => '0x' + Number(n).toString(16);
const CONTROLS = new Set(['null', 'oracle']);
const TOOL_META = {
  null: ['null', 'control, packed file as dump', 'null'],
  oracle: ['oracle', 'control, known key and OEP', 'orcl'],
  unipacker: ['unipacker 1.0.8', 'cli default, start at entry', 'uni'],
  'unipacker+wx': ['unipacker + wx', 'hop check off, write-then-execute on', 'uni+wx'],
  'upx-d': ['upx -d', 'static, never runs the file', 'upx-d'],
};
const PLANNED = [['L5', 'hollowing']];
// where on the S0..S4 line a verdict puts the dump. schematic order of events, not measured time.
const STAGE_POS = { 'dumped-too-early': 0.06, 'oep-unrecovered': 0.67, 'oep-bytes-stolen': 0.8, 'imports-unrecovered': 0.9, recovered: 0.95, 'tool-crashed': 0.06 };
const SLABS = [
  { name: '.text', t: 0.42, kind: 'text', note: 'xor in place' },
  { name: '.data', t: 0.14 }, { name: '.rdata', t: 0.14, note: 'tls callbacks field repointed' },
  { name: '.idata', t: 0.14, note: 'untouched' }, { name: '.tls', t: 0.14 }, { name: '.reloc', t: 0.14, note: 'kept, aslr cleared' },
  { name: '.pk', t: 0.14, kind: 'pk', note: 'stub and beacon code' },
];

const toolLabel = (t) => (TOOL_META[t] ? TOOL_META[t][0] : t);
const state = { rows: [], tools: [], kind: {}, sel: 0, plate: null };
const ours = (r) => (state.kind[r.layer] || {}).kind !== 'known';

async function load() {
  const r = await fetch('../results/matrix.json', { cache: 'no-store' });
  if (!r.ok) throw new Error('http ' + r.status);
  const d = await r.json();
  if (d.schema !== 1 || !Array.isArray(d.rows)) throw new Error('unexpected matrix.json shape');
  return d;
}

function showState(title, body) {
  $('headline').textContent = title; $('lede').textContent = body;
  $('stats').innerHTML = ''; $('matrix').innerHTML = ''; $('detail').innerHTML = '';
  $('plate').hidden = true; document.querySelector('.matrix-section').hidden = true;
}

function summarize(rows) {
  const subject = state.tools.find((t) => !CONTROLS.has(t));
  const sr = rows.filter((r) => r.tool === subject && ours(r));
  if (!subject || !sr.length) return { h: 'no unpacker has run yet.', l: 'only the controls are in the matrix. run tools/harness.py with an unpacker.' };
  const live = (t) => rows.filter((r) => r.tool === t && r.mode === 'live');
  const own = live('oepdump'), ps = live('pe-sieve'), won = (x) => x.filter((r) => r.verdict === 'recovered').length;
  if (own.length && ps.length) {
    return { h: `pe-sieve recovered ${won(ps)} of ${ps.length}. oepdump recovered ${won(own)} of ${own.length}.`,
      l: 'live runs on real windows, against our own packers. every miss has a cause label, click a cell to read it. oepdump was built against these layers, so this is not a claim about commercial packers. pe-sieve does not try to find the entry point, and that is what most of its misses are.' };
  }
  const n = sr.length, rec = sr.filter((r) => r.verdict === 'recovered').length, layer = sr[0].layer;
  const nullRows = rows.filter((r) => r.tool === 'null');
  const fix = state.tools.find((t) => t !== subject && !CONTROLS.has(t) && t.startsWith(subject) && rows.filter((r) => r.tool === t && ours(r)).every((r) => r.verdict === 'recovered'));
  const sameAsPacked = sr.every((r) => { const z = nullRows.find((x) => x.program === r.program && x.layer === r.layer); return z && z.score && r.score && z.score.text_match === r.score.text_match; });
  if (rec === 0 && sr.every((r) => r.verdict === 'dumped-too-early') && sameAsPacked) {
    const hop = sr.every((r) => /Section hopping detected into \.pk/.test(r.note));
    return { h: `${toolLabel(subject).split(' ')[0]} dumped the stub, not the program.`,
      l: `on ${n} of ${n} ${layer} samples the dump equals the packed file.` + (hop ? ' for a packer it does not recognise, its section-hop check fires on the first instruction, so it saves the image before the stub has decrypted a byte.' : ' it never got past the first label.') +
        (fix ? ` with its write-then-execute check on instead, it recovers all ${n}.` : '') };
  }
  const causes = {}; sr.forEach((r) => { if (r.verdict !== 'recovered') causes[r.verdict] = (causes[r.verdict] || 0) + 1; });
  const top = Object.entries(causes).sort((a, b) => b[1] - a[1])[0];
  return { h: `${toolLabel(subject).split(' ')[0]} recovered ${rec} of ${n} ${layer} samples.`, l: top ? `most common cause on the rest: ${top[0]} (${top[1]}).` : 'every run recovered.' };
}

function renderHero(d) {
  const rows = d.rows, layers = [...new Set(rows.map((r) => r.layer))];
  const modes = [...new Set(rows.map((r) => r.mode))];
  $('status').textContent = `${rows.length} runs // mode: ${modes.join(', ')}${modes.every((m) => m === 'live') ? '' : ', not final'}`;
  $('kicker').textContent = `// ${rows.length} runs · ${state.tools.length} tools · layer ${layers.join(' ')}`;
  const s = summarize(rows); $('headline').textContent = s.h; $('lede').textContent = s.l;
  const subject = state.tools.find((t) => !CONTROLS.has(t));
  const cnt = (tool) => { const r = rows.filter((x) => x.tool === tool && ours(x)); return [r.filter((x) => x.verdict === 'recovered').length, r.length]; };
  const other = state.tools.find((t) => t !== subject && !CONTROLS.has(t) && subject && t.startsWith(subject));
  const stat = (v, k, cls, id) => `<div><dt>${k}</dt><dd class="${cls || ''}"${id ? ` id="${id}"` : ''}>${v}</dd></div>`;
  let html = '';
  if (subject) { const [a, b] = cnt(subject); html += stat(`${a} / ${b}`, `recovered by ${toolLabel(subject).split(' ')[0]}`, a === 0 ? 'bad' : a === b ? 'good' : ''); }
  if (other) { const [a, b] = cnt(other); html += stat(`${a} / ${b}`, `recovered by ${toolLabel(other)}`, a === b ? 'good' : a === 0 ? 'bad' : ''); }
  else if (state.tools.includes('oracle')) { const [a, b] = cnt('oracle'); html += stat(`${a} / ${b}`, 'recovered by the oracle control', a === b ? 'good' : 'bad'); }
  html += `<div><dt id="stat-sel-k"></dt><dd id="stat-sel"></dd></div>`;
  $('stats').innerHTML = html;
}

function renderMatrix(d) {
  const rows = d.rows, layers = [...new Set(rows.map((r) => r.layer))];
  const head = `<colgroup><col class="c-layer"><col class="c-prog">${state.tools.map(() => '<col>').join('')}</colgroup>
    <thead><tr><th scope="col"><span class="sr-only">layer</span></th><th scope="col">program</th>${state.tools.map((t) => {
      const m = TOOL_META[t] || [t, '']; return `<th scope="col"><span class="long">${esc(m[0])}</span><span class="short" aria-hidden="true">${esc(m[2] || m[0])}</span><small>${esc(m[1])}</small></th>`; }).join('')}</tr></thead>`;
  let body = '';
  layers.forEach((layer) => {
    const lr = rows.filter((r) => r.layer === layer);
    const progs = [...new Set(lr.map((r) => r.program))].sort();
    body += '<tbody>' + progs.map((p, pi) => {
      const cells = state.tools.map((t) => {
        const i = rows.findIndex((r) => r.layer === layer && r.program === p && r.tool === t);
        if (i < 0) return '<td class="na" aria-label="not run">·</td>';
        const r = rows[i], refused = /NotPacked/.test(r.note || ''), cls = r.verdict === 'recovered' ? 'good' : CONTROLS.has(t) || refused ? 'ctl' : '';
        return `<td><button class="cell ${cls}" data-row="${i}" aria-pressed="false" aria-label="${esc(p)} by ${esc(toolLabel(t))}: ${esc(r.verdict)}"><span class="dot"></span><span class="v">${esc(r.verdict)}</span></button></td>`;
      }).join('');
      return `<tr data-program="${esc(p)}" data-layer="${esc(layer)}"><td class="layer" ${pi ? 'aria-hidden="true"' : ''}>${pi ? '' : esc(layer) + (state.kind[layer] && state.kind[layer].kind === 'known' ? '<small>control</small>' : '')}</td><th scope="row" class="prog">${esc(p)}</th>${cells}</tr>`;
    }).join('') + '</tbody>';
  });
  const left = PLANNED.filter(([l]) => !layers.includes(l));
  if (left.length) body += `<tbody><tr class="ghost"><td class="layer" aria-hidden="true">${left[0][0]}</td><td colspan="${state.tools.length + 1}">${left.map(([l, n]) => `${l} ${n}`).join(' · ')} // not built yet, so no cells</td></tr></tbody>`;
  $('matrix').innerHTML = head + body;
  $('matrix').addEventListener('click', (e) => { const b = e.target.closest('.cell'); if (b) select(+b.dataset.row); });
}

function select(i) {
  const r = state.rows[i]; state.sel = i;
  document.querySelectorAll('.cell').forEach((b) => b.setAttribute('aria-pressed', String(+b.dataset.row === i)));
  document.querySelectorAll('.matrix tr').forEach((tr) => tr.classList.toggle('is-selected', tr.dataset.program === r.program && tr.dataset.layer === r.layer));
  const s = r.score, good = r.verdict === 'recovered';
  $('detail').innerHTML = `<h2>${esc(r.program)} × ${esc(toolLabel(r.tool))}<em class="${good ? 'good' : ''}">${esc(r.verdict)}</em></h2><dl>` +
    (s ? `<dt>text_match</dt><dd>${s.text_match}</dd>
    <dt>oep_ok</dt><dd>${s.oep_ok}  (dump ${hex(s.dump_oep_rva)}, truth ${hex(s.orig_oep_rva)})</dd>
    <dt>imports</dt><dd>${s.imports}  (${s.imports_dump} of ${s.imports_orig})</dd>` : '<dt>dump</dt><dd>none produced</dd>') +
    `<dt>tool note</dt><dd>${esc(r.note || 'none')}</dd><dt>mode</dt><dd>${esc(r.mode)}, ${esc(r.seconds)}s</dd></dl>`;
  if ($('stat-sel')) { $('stat-sel').textContent = s ? (s.text_match === 0 ? '0' : (s.text_match * 100).toFixed(s.text_match < 0.1 ? 1 : 0)) + '%' : 'n/a'; $('stat-sel-k').textContent = `.text match, ${r.program}`; }
  $('plate-title').textContent = `plate 1 // ${r.program} after ${r.layer}`;
  const known = !ours(r);
  $('plate').classList.toggle('is-off', known);
  if (known) $('plate-title').textContent = `plate 1 // L1 only, ${r.layer} has no stage beacons`;
  const pos = known ? undefined : STAGE_POS[r.verdict], m = $('marker-sel'), ref = $('marker-ref');
  m.classList.toggle('is-hidden', pos === undefined);
  m.classList.toggle('is-ok', good); m.classList.toggle('is-ctl', CONTROLS.has(r.tool) && !good);
  if (pos !== undefined) m.style.left = pos * 100 + '%';
  m.classList.toggle('is-right', pos > 0.8);
  $('marker-sel-label').textContent = r.tool === 'null' ? 'null control dumped here' : r.tool === 'oracle' ? 'oracle (known key)' : toolLabel(r.tool) + ' dumped here';
  ref.classList.toggle('is-hidden', r.tool === 'oracle' || known);
  const dec = !!s && s.text_match >= 0.5;
  $('plate-alt').textContent = `${r.program} after ${r.layer}: .text is ${dec ? 'decrypted' : 'still encrypted'} in the ${toolLabel(r.tool)} dump. verdict ${r.verdict}.`;
  if (state.plate && !known) state.plate.set({ decrypted: dec, stubGone: good });
}

(async function main() {
  try {
    const d = await load();
    if (!d.rows.length) return showState('nothing to show yet.', 'results/matrix.json has no rows. run tools/harness.py.');
    state.kind = d.layers || {}; state.rows = d.rows; state.tools = [...new Set(d.rows.map((r) => r.tool))];
    renderHero(d); renderMatrix(d);
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    state.plate = createPlate($('scene'), $('slab-labels'), SLABS, { reduceMotion: reduce });
    if (!state.plate) $('nogl').hidden = false;
    const first = d.rows.findIndex((r) => ours(r) && !CONTROLS.has(r.tool) && r.verdict !== 'recovered');
    select(first >= 0 ? first : 0);
  } catch (e) {
    showState('could not read the results.', `${e.message}. serve the repo root and open /web/: python3 -m http.server 8080`);
  }
})();
