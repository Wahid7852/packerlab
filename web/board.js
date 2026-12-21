// the scoreboard: tools by layer, click a cell to see how far each dump got. used by the dashboard and the landing page.
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const TOOLS = [
  ['oepdump', 'oepdump', 'ours'], ['pe-sieve', 'pe-sieve', 'detector and dumper'], ['mal_unpack', 'mal_unpack', 'launches and dumps'],
  ['unipacker+wx', 'unipacker, tuned', 'write-then-execute on'], ['unipacker', 'unipacker', 'default settings'], ['upx-d', 'upx -d', 'undoes UPX only'],
];
const CONTROLS = [['oracle', 'oracle', 'given the key and entry point'], ['null', 'nothing', 'packed file handed back']];
const LAYERS = [['L1', 'encrypted code'], ['L2', 'anti-debug'], ['L3', 'hidden imports'], ['L4', 'stolen bytes'], ['L5', 'hollowing'], ['UPX', 'known packer'], ['MPRESS', 'unseen packer']];
const WHY = {
  recovered: 'code, entry point and imports all came back.',
  'dumped-too-early': 'saved before the code was decrypted.',
  'oep-unrecovered': 'the code is back, the entry point is not.',
  'oep-bytes-stolen': 'right entry point, but the first instructions were moved away.',
  'imports-unrecovered': 'the code is back, the import table is incomplete.',
  'no-dump': 'produced nothing. usually the tool does not handle this packer.',
  'tool-crashed': 'the tool itself died.', 'sample-crashed': 'the sample crashed on its own.',
  'early-exit': 'the sample quit before decrypting.', 'anti-analysis-tripped': 'the sample noticed it was being watched.',
};
const STEPS = [['code', (s) => s.text_match >= 0.5], ['entry point', (s) => s.oep_ok], ['first bytes', (s) => s.oep_bytes_ok !== false], ['imports', (s) => s.imports >= 0.9]];

export async function load(url) {
  const r = await fetch(url, { cache: 'no-store' });
  if (!r.ok) throw new Error('http ' + r.status);
  const d = await r.json();
  if (d.schema !== 1 || !Array.isArray(d.rows)) throw new Error('unexpected matrix.json shape');
  return d;
}

/** one line per run: what came back, step by step */
export function steps(rows, label) {
  const mark = (ok) => `<td class="${ok ? 'yes' : 'no'}"><i></i><span>${ok ? 'back' : 'missing'}</span></td>`;
  return `<table class="steps"><thead><tr><th scope="col"><span class="sr">run</span></th>${STEPS.map(([n]) => `<th scope="col">${n}</th>`).join('')}<th scope="col">verdict</th></tr></thead><tbody>` +
    rows.map((r) => `<tr><th scope="row">${esc(label(r))}</th>${r.score ? STEPS.map(([, f]) => mark(f(r.score))).join('') : '<td class="none" colspan="4">no dump to check</td>'}<td class="v ${r.verdict === 'recovered' ? 'yes' : 'no'}">${esc(r.verdict)}</td></tr>`).join('') +
    '</tbody></table>';
}

export function board(host, data) {
  const of = (t, l) => data.rows.filter((r) => r.tool === t && r.layer === l);
  const layers = LAYERS.filter(([l]) => data.rows.some((r) => r.layer === l));
  const cell = (t, name, l) => {
    const rows = of(t, l);
    if (!rows.length) return `<td data-layer="${l}" class="skip"><span>not run</span></td>`;
    const won = rows.filter((r) => r.verdict === 'recovered').length;
    const cause = rows.find((r) => r.verdict !== 'recovered')?.verdict || 'recovered';
    const tone = won === rows.length ? 'all' : won ? 'some' : 'none';
    return `<td data-layer="${l}"><button class="${tone}" data-t="${esc(t)}" data-l="${l}" aria-pressed="false" aria-label="${esc(name)}, ${l}: ${won} of ${rows.length} recovered, ${esc(cause)}"><b>${won}<small>/${rows.length}</small></b><span>${esc(cause)}</span></button></td>`;
  };
  const body = (list) => list.filter(([t]) => data.rows.some((r) => r.tool === t)).map(([t, name, note]) => {
    const modes = [...new Set(data.rows.filter((r) => r.tool === t).map((r) => r.mode))].join(', ');
    return `<tr><th scope="row">${esc(name)}<small>${esc(note)} · ${esc(modes)}</small></th>${layers.map(([l]) => cell(t, name, l)).join('')}</tr>`;
  }).join('');
  host.innerHTML = `<table class="board"><thead><tr><th scope="col"><span class="sr">tool</span></th>${layers.map(([l, n]) => `<th scope="col">${l}<small>${n}</small></th>`).join('')}</tr></thead>
    <tbody>${body(TOOLS)}</tbody><tbody class="controls" hidden>${body(CONTROLS)}</tbody></table>
    <p class="note">numbers are programs recovered. only <em>live</em> runs on real windows are final. <button class="toggle" aria-expanded="false">show the controls</button></p>
    <div class="drill"></div>`;
  const drill = host.querySelector('.drill');
  const pick = (b) => {
    const { t, l } = b.dataset, rows = of(t, l);
    host.querySelectorAll('.board button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    const cause = rows.find((r) => r.verdict !== 'recovered')?.verdict || 'recovered';
    const name = [...TOOLS, ...CONTROLS].find((x) => x[0] === t)[1];
    drill.innerHTML = `<h3 aria-live="polite">${esc(name)} on ${l}: ${WHY[cause] || esc(cause)}</h3>${steps(rows, (r) => r.program)}`;
  };
  const t_ = (b) => b.dataset.t;
  host.addEventListener('click', (e) => {
    const b = e.target.closest('.board button');
    if (b) { history.replaceState(null, '', `#cell=${encodeURIComponent(t_(b))}/${b.dataset.l}`); return pick(b); }
    const t = e.target.closest('.toggle');
    if (!t) return;
    const c = host.querySelector('.controls'); c.hidden = !c.hidden;
    t.setAttribute('aria-expanded', String(!c.hidden)); t.textContent = c.hidden ? 'show the controls' : 'hide the controls';
  });
  const [, t, l] = location.hash.match(/^#cell=([^/]+)\/(\w+)$/) || [];
  const at = (tool, layer) => [...host.querySelectorAll('.board button')].find((x) => x.dataset.t === tool && x.dataset.l === layer);
  const first = at(t && decodeURIComponent(t), l) || at('unipacker+wx', 'L4') || host.querySelector('.board button');
  if (first) pick(first);
}
