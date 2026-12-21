// the scoreboard: tools by layer, click a cell to see how far each dump got. used by the dashboard and the landing page.
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const TOOLS = [
  ['oepdump', 'oepdump', 'ours'], ['pe-sieve', 'pe-sieve', 'detector and dumper'], ['mal_unpack', 'mal_unpack', 'launches and dumps'],
  ['unipacker+wx', 'unipacker, tuned', 'write-then-execute on'], ['unipacker', 'unipacker', 'default settings'], ['upx-d', 'upx -d', 'undoes UPX only'],
];
const CONTROLS = [['oracle', 'oracle', 'given the key and entry point'], ['null', 'nothing', 'packed file handed back']];
const LAYERS = [['L1', 'encrypted code'], ['L2', 'anti-debug'], ['L3', 'hidden imports'], ['L4', 'stolen bytes'], ['L5', 'hollowing'], ['UPX', 'known packer'], ['MPRESS', 'second packer']];
// verdict slug -> [short words for a cell, one sentence, what to do next]
const SAY = {
  recovered: ['recovered', 'the whole program came back.', ''],
  'dumped-too-early': ['stopped too early', 'it saved the file before the code was decrypted.', 'dump later, once memory written at run time starts to execute.'],
  'oep-unrecovered': ['no entry point', 'the code came back, but not where the program starts.', 'the code is readable as it is. set the entry point by hand to run it.'],
  'oep-bytes-stolen': ['first lines moved', 'it found the start, but the first instructions were moved elsewhere.', 'follow the jump at the entry point and put those instructions back.'],
  'imports-unrecovered': ['imports incomplete', 'the code came back, but the list of Windows functions it calls did not.', 'rebuild the import table from the running process.'],
  'no-dump': ['no output', 'it produced no file.', 'try a tool that works on packers it has never seen.'],
  'tool-crashed': ['tool crashed', 'the unpacker itself died.', 'run it again by hand and read its own error.'],
  'sample-crashed': ['program crashed', 'the packed program crashed on its own.', 'check the packed file runs before blaming the unpacker.'],
  'early-exit': ['quit early', 'the program quit before decrypting itself.', 'run it with the arguments or environment it expects.'],
  'anti-analysis-tripped': ['tool was spotted', 'the program noticed it was being watched and stopped.', 'hide the debugger, or use a tool that does not attach one.'],
};
// failures that are by design: say so instead of letting them read as a broken tool
const EXPECTED = {
  'pe-sieve': 'expected: pe-sieve looks for injected code. it does not search for an entry point.',
  mal_unpack: 'expected: mal_unpack looks for injected code. it does not search for an entry point.',
  'upx-d': 'expected: upx -d only undoes UPX.',
};
const STEPS = [['code', (s) => s.text_match >= 0.5], ['entry point', (s) => s.oep_ok], ['first lines', (s) => s.oep_bytes_ok !== false], ['imports', (s) => s.imports >= 0.9]];
// 1 back, 0 lost, null not reached: with the code still encrypted nothing after it means anything
const got = (r) => !r.score ? STEPS.map(() => null) : STEPS.map(([, f], i) => (i && !STEPS[0][1](r.score)) ? null : f(r.score) ? 1 : 0);
const WORD = { 1: 'back', 0: 'lost', null: 'not reached' };
const state = (v) => v === 1 ? 'yes' : v === 0 ? 'no' : 'na';
const say = (v) => SAY[v] || [v, v, ''];
const track = (g) => `<span class="track" aria-hidden="true">${g.map((v) => `<i class="${state(v)}"></i>`).join('')}</span>`;

export async function load(url) {
  const r = await fetch(url, { cache: 'no-store' });
  if (!r.ok) throw new Error('http ' + r.status);
  const d = await r.json();
  if (d.schema !== 1 || !Array.isArray(d.rows)) throw new Error('unexpected matrix.json shape');
  return d;
}

/** one line per run: what came back, step by step */
export function steps(rows, label) {
  const mark = (v) => `<td class="${state(v)}"><i></i><span>${WORD[v]}</span></td>`;
  return `<table class="steps"><thead><tr><th scope="col"><span class="sr">run</span></th>${STEPS.map(([n]) => `<th scope="col">${n}</th>`).join('')}<th scope="col">result</th></tr></thead><tbody>` +
    rows.map((r) => `<tr><th scope="row">${esc(label(r))}</th>${got(r).map(mark).join('')}<td class="v ${r.verdict === 'recovered' ? 'yes' : ''}">${esc(say(r.verdict)[0])}</td></tr>`).join('') +
    '</tbody></table>';
}

/** the picked cell, explained once. programs get their own rows only when they differ */
function explain(t, name, layer, rows) {
  const bad = rows.find((r) => r.verdict !== 'recovered'), r = bad || rows[0];
  const [, sentence, next] = say(r.verdict);
  const same = rows.every((x) => x.verdict === r.verdict && got(x).join() === got(r).join());
  const expected = bad && (t !== 'upx-d' || bad.verdict === 'no-dump') && EXPECTED[t];
  const programs = rows.map((x) => x.program.replace(/\.exe$/, '')).join(', ');
  return `<h3 aria-live="polite">${esc(name)} on ${esc(layer)}: ${esc(sentence)}</h3>` +
    (expected ? `<p class="why">${esc(expected)}</p>` : '') + (bad && next ? `<p class="why"><b>next</b> ${esc(next)}</p>` : '') +
    (same
      ? `<ol class="path">${got(r).map((v, i) => `<li class="${state(v)}"><i></i>${STEPS[i][0]}<small>${WORD[v]}</small></li>`).join('')}</ol><p class="all-of">the same for all ${rows.length} programs: ${esc(programs)}.</p>`
      : steps(rows, (x) => x.program));
}

export function board(host, data) {
  const of = (t, l) => data.rows.filter((r) => r.tool === t && r.layer === l);
  const layers = LAYERS.filter(([l]) => data.rows.some((r) => r.layer === l));
  const cell = (t, name, l) => {
    const rows = of(t, l);
    if (!rows.length) return `<td data-layer="${l}" class="skip"><span>not tested</span></td>`;
    const won = rows.filter((r) => r.verdict === 'recovered').length;
    const r = rows.find((x) => x.verdict !== 'recovered') || rows[0];
    const tone = won === rows.length ? 'all' : won ? 'some' : 'none';
    const words = won && won < rows.length ? `${say(r.verdict)[0]} on ${rows.length - won}` : say(r.verdict)[0];
    return `<td data-layer="${l}"><button class="${tone}" data-t="${esc(t)}" data-l="${l}" aria-pressed="false" aria-label="${esc(name)}, ${l}: ${won} of ${rows.length} recovered, ${esc(words)}">${track(got(r))}<span>${esc(words)}</span><small>${won} of ${rows.length}</small></button></td>`;
  };
  const body = (list) => list.filter(([t]) => data.rows.some((r) => r.tool === t)).map(([t, name, note]) => {
    const modes = [...new Set(data.rows.filter((r) => r.tool === t).map((r) => r.mode))].join(', ');
    return `<tr><th scope="row">${esc(name)}<small>${esc(note)} · ${esc(modes)}</small></th>${layers.map(([l]) => cell(t, name, l)).join('')}</tr>`;
  }).join('');
  host.innerHTML = `<p class="legend">${track([1, 1, 1, 1])} each mark is one thing to get back, left to right: ${STEPS.map(([n]) => n).join(', ')}. filled is back, hollow is lost.</p><table class="board"><thead><tr><th scope="col"><span class="sr">tool</span></th>${layers.map(([l, n]) => `<th scope="col">${l}<small>${n}</small></th>`).join('')}</tr></thead>
    <tbody>${body(TOOLS)}</tbody><tbody class="controls" hidden>${body(CONTROLS)}</tbody></table>
    <p class="note">counts are programs recovered in full. only <em>live</em> runs on real windows are final. <button class="toggle" aria-expanded="false">show the controls</button></p>
    <div class="drill"></div>`;
  const drill = host.querySelector('.drill');
  const pick = (b) => {
    const { t, l } = b.dataset, rows = of(t, l);
    host.querySelectorAll('.board button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    const name = [...TOOLS, ...CONTROLS].find((x) => x[0] === t)[1];
    drill.innerHTML = explain(t, name, l, rows);
  };
  const t_ = (b) => b.dataset.t;
  host.addEventListener('click', (e) => {
    const b = e.target.closest('.board button');
    if (b) { history.replaceState(null, '', `#cell=${encodeURIComponent(t_(b))}/${b.dataset.l}`); pick(b);
      // on narrow screens the explanation is far below the tapped cell
      if (drill.getBoundingClientRect().top > innerHeight) drill.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
      return; }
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
