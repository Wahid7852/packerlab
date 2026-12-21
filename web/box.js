// the scanner: a glass box holding a program's three parts. a scan plane sweeps across and colours each
// part green (the tool got it) or orange (still hidden), then the lid lifts as far as the tool got.
import * as THREE from './vendor/three.module.min.js';

const COBALT = 0x1f5eff, INK = 0x0e1420, GREEN = 0x17a857, ORANGE = 0xf26a00, SLATE = 0x8b95ad;
const W = 4.2, H = 2.3, D = 3.2;

export function stage(host) {
  const canvas = host.querySelector('canvas'), svg = host.querySelector('svg');
  let renderer;
  try { renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true }); }
  catch { host.classList.add('flat'); return null; }
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const scene = new THREE.Scene();
  const camera = new THREE.OrthographicCamera(-1, 1, 1, -1, 0.1, 100);
  scene.add(new THREE.HemisphereLight(0xffffff, 0xaab6d6, 2.2));
  const sun = new THREE.DirectionalLight(0xffffff, 1.4); sun.position.set(3, 8, 5); scene.add(sun);

  const flat = (color, opacity) => new THREE.MeshBasicMaterial({ color, transparent: true, opacity, depthWrite: false, side: THREE.DoubleSide });
  const mesh = (geo, mat, x = 0, y = 0, z = 0, parent) => { const m = new THREE.Mesh(geo, mat); m.position.set(x, y, z); parent.add(m); return m; };
  const cuboid = (w, h, d) => new THREE.BoxGeometry(w, h, d);
  // edges as thin bars: webgl lines are one pixel wide and vanish on dense screens
  function frame(parent, w, h, d, color, t = 0.035) {
    const mat = new THREE.MeshBasicMaterial({ color });
    for (const y of [-h / 2, h / 2]) for (const z of [-d / 2, d / 2]) mesh(cuboid(w + t, t, t), mat, 0, y, z, parent);
    for (const x of [-w / 2, w / 2]) for (const z of [-d / 2, d / 2]) mesh(cuboid(t, h, t), mat, x, 0, z, parent);
    for (const x of [-w / 2, w / 2]) for (const y of [-h / 2, h / 2]) mesh(cuboid(t, t, d), mat, x, y, 0, parent);
  }

  const parcel = new THREE.Group(); scene.add(parcel);
  const body = new THREE.Group(); body.position.y = H / 2; parcel.add(body);
  mesh(cuboid(W, H, D), flat(COBALT, 0.07), 0, 0, 0, body);
  frame(body, W, H, D, COBALT);
  mesh(cuboid(W, 0.06, D), flat(COBALT, 0.14), 0, 0.03, 0, parcel);
  // lid, hinged on the back edge
  const hinge = new THREE.Group(); hinge.position.set(0, H, -D / 2); parcel.add(hinge);
  const lid = new THREE.Group(); lid.position.set(0, 0.09, D / 2); hinge.add(lid);
  mesh(cuboid(W, 0.16, D), flat(COBALT, 0.2), 0, 0, 0, lid);
  frame(lid, W, 0.16, D, COBALT);

  // the three parts. each remembers its meshes so the scan can repaint them
  const parts = {};
  function part(name, x, z, pieces) {
    const group = new THREE.Group(); group.position.set(x, 0.14, z); parcel.add(group);
    const mat = new THREE.MeshLambertMaterial({ color: SLATE, transparent: true });
    const line = new THREE.LineBasicMaterial({ color: SLATE });
    for (const [geo, px, py, pz, rx = 0] of pieces) {
      const m = mesh(geo, mat, px, py, pz, group); m.rotation.x = rx;
      m.add(new THREE.LineSegments(new THREE.EdgesGeometry(geo, 25), line));
    }
    parts[name] = { group, mat, line, x, y: 0.14, state: 'unknown', anchor: new THREE.Vector3() };
  }
  part('code', -1.05, 0.35, [0, 1, 2, 3, 4].map((i) => [cuboid(1.55, 0.17, 1.55), 0, 0.09 + i * 0.29, 0]));
  part('start', 1.2, -0.55, [[new THREE.ConeGeometry(0.34, 0.75, 24), 0, 0.38, 0, Math.PI], [new THREE.SphereGeometry(0.46, 24, 16), 0, 1.05, 0]]);
  part('list', 0.55, 0.95, [0, 1, 2, 3].map((i) => [cuboid(0.34, 0.62, 0.34), i * 0.47, 0.31, 0]));
  parts.code.anchor.set(-0.6, 0.8, 0.5); parts.start.anchor.set(0.25, 1.15, 0); parts.list.anchor.set(1.4, 0.45, 0);
  const LOOK = { unknown: [SLATE, 0.5, SLATE], found: [GREEN, 0.95, 0x0b6b37], hidden: [ORANGE, 0.14, ORANGE] };
  function paint(p, state) {
    const [color, opacity, edge] = LOOK[state];
    p.state = state; p.mat.color.set(color); p.mat.opacity = opacity; p.mat.depthWrite = state === 'found'; p.line.color.set(edge);
  }

  // the scan plane
  const scan = new THREE.Group(); scene.add(scan);
  const sheet = new THREE.Group(); sheet.position.y = H / 2 + 0.05; scan.add(sheet);
  mesh(cuboid(0.02, H + 0.5, D + 0.5), flat(COBALT, 0.16), 0, 0, 0, sheet);
  frame(sheet, 0.02, H + 0.5, D + 0.5, INK, 0.07);

  // contact shadow
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d'), fade = g.createRadialGradient(64, 64, 10, 64, 64, 62);
  fade.addColorStop(0, 'rgba(14,20,32,.28)'); fade.addColorStop(1, 'rgba(14,20,32,0)'); g.fillStyle = fade; g.fillRect(0, 0, 128, 128);
  const shadow = mesh(new THREE.PlaneGeometry(W * 1.9, D * 2), new THREE.MeshBasicMaterial({ map: new THREE.CanvasTexture(c), transparent: true, depthWrite: false }), 0, -0.02, 0, scene);
  shadow.rotation.x = -Math.PI / 2;

  let az = 0.7, el = 0.56, dragging = false, last = null, run = null, visible = true, raf = 0, size = [1, 1];
  const ease = (t) => 1 - (1 - Math.min(1, Math.max(0, t))) ** 4;

  function resize() {
    const w = host.clientWidth, h = host.clientHeight;
    if (!w || !h) return;
    size = [w, h]; renderer.setSize(w, h, false);
    const narrow = w < 640;
    // world units tall: enough for the open box, and never wider than the space between the labels
    const tall = Math.max(5.9, (narrow ? 6.4 : 10) / (w / h));
    camera.top = tall / 2; camera.bottom = -tall / 2; camera.right = tall * w / h / 2; camera.left = -camera.right;
    camera.updateProjectionMatrix();
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    wake();
  }

  const v = new THREE.Vector3();
  function leaders() {
    const box = host.getBoundingClientRect();
    let d = '';
    for (const li of host.querySelectorAll('.parts li')) {
      if (getComputedStyle(li).position !== 'absolute') break;
      const p = parts[li.dataset.part];
      v.copy(p.anchor).add(p.group.position).applyMatrix4(parcel.matrixWorld).project(camera);
      const x = (v.x + 1) / 2 * size[0], y = (1 - v.y) / 2 * size[1], r = li.getBoundingClientRect();
      const left = r.left - box.left < size[0] / 2;
      const lx = left ? r.right - box.left + 8 : r.left - box.left - 8, ly = r.top - box.top + 14;
      d += `<path d="M${lx} ${ly}H${lx + (left ? 22 : -22)}L${x} ${y}"/><circle cx="${x}" cy="${y}" r="4"/>`;
    }
    svg.innerHTML = d;
  }

  function draw(now) {
    raf = 0;
    if (run) {
      const t = now - run.t0;
      // 1. the box slides in along the belt, 2. the scan crosses it, 3. the lid lifts
      const inT = run.moved ? ease(t / 420) : 1;
      parcel.position.x = run.moved ? (1 - inT) * 3.4 * Math.sign(run.moved) : 0;
      const sweep = Math.min(1, Math.max(0, (t - run.scanAt) / 850));
      scan.position.x = -W / 2 - 0.35 + sweep * (W + 0.7);
      scan.visible = t > run.scanAt && sweep < 1;
      for (const [name, p] of Object.entries(parts)) {
        if (sweep >= 1 || scan.position.x >= p.x) { const to = run.to[name]; if (p.state !== to) paint(p, to); }
      }
      const lift = ease((t - run.scanAt - 850) / 600);
      hinge.rotation.x = run.from + (run.open - run.from) * lift;
      hinge.position.y = H + run.fromRise + (run.rise - run.fromRise) * lift;
      for (const p of Object.values(parts)) p.group.position.y = p.y + (p.state === 'found' && run.opened ? lift * 0.22 : 0);
      if (t > run.scanAt + 1500) run = null;
    }
    const sway = reduce || dragging ? 0 : Math.sin(now / 2600) * 0.035;
    const a = az + sway;
    camera.position.set(Math.sin(a) * Math.cos(el), Math.sin(el), Math.cos(a) * Math.cos(el)).multiplyScalar(20);
    camera.lookAt(0, 1.65, 0);
    parcel.updateMatrixWorld(true); shadow.position.x = parcel.position.x;
    renderer.render(scene, camera);
    leaders();
    if (run || !reduce) wake();
  }
  function wake() { if (!raf && visible && !document.hidden) raf = requestAnimationFrame(draw); }

  canvas.addEventListener('pointerdown', (e) => { dragging = true; last = [e.clientX, e.clientY]; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    az = Math.min(1.45, Math.max(-0.1, az - (e.clientX - last[0]) * 0.008));
    el = Math.min(1.1, Math.max(0.25, el + (e.clientY - last[1]) * 0.005));
    last = [e.clientX, e.clientY]; host.classList.add('turned'); wake();
  });
  for (const type of ['pointerup', 'pointercancel']) canvas.addEventListener(type, () => { dragging = false; wake(); });
  canvas.addEventListener('dblclick', () => { az = 0.7; el = 0.56; wake(); });
  new ResizeObserver(resize).observe(host);
  new IntersectionObserver((all) => { visible = all.at(-1).isIntersecting; wake(); }).observe(host);
  document.addEventListener('visibilitychange', wake);
  Object.values(parts).forEach((p) => paint(p, 'unknown'));
  resize();

  return {
    /** s: summary of one tool on one box, or null. moved: which way the belt went */
    show(s, moved) {
      const got = s ? Object.values(s.parts).filter(Boolean).length : 0;
      const open = s && !s.opened ? -0.05 * got : 0, rise = s?.opened ? 1.05 : 0;
      const to = Object.fromEntries(Object.keys(parts).map((k) => [k, !s ? 'unknown' : s.parts[k] ? 'found' : 'hidden']));
      Object.values(parts).forEach((p) => paint(p, 'unknown'));
      const scanAt = moved ? 360 : 80;
      // reduced motion: start past the end, so the first frame is the finished state
      run = { t0: performance.now() - (reduce ? 1e5 : 0), moved, scanAt, to, open, rise, opened: !!s?.opened, from: moved ? 0 : hinge.rotation.x, fromRise: moved ? 0 : hinge.position.y - H };
      wake();
    },
  };
}
