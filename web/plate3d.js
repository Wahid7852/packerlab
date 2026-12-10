// procedural 3D plate: a PE as stacked section slabs. no models, no textures, flat editorial shading.
// the .text slab goes from dark (still encrypted) to pale green (decrypted) and the .pk slab fades when the stub is gone.
import * as THREE from './vendor/three.module.min.js';

const W = 2.9, D = 1.4, GAP = 0.34;
const INK = 0x1e1a15;

const PALETTE = {
  plain: { top: 0xf2ece0, front: 0xd8cdb8, side: 0xc4b9a3 },
  textEnc: { top: 0x5b5247, front: 0x3e372f, side: 0x4a4339 },
  textDec: { top: 0xc9d3b8, front: 0x8fa27a, side: 0x7d9068 },
  pk: { top: 0xe4c3b5, front: 0xb2472a, side: 0x9a3c22 },
};

function mats(p) {
  const m = (c) => new THREE.MeshBasicMaterial({ color: c, transparent: true });
  // box face order: +x, -x, +y, -y, +z, -z
  return [m(p.side), m(p.side), m(p.top), m(p.top), m(p.front), m(p.front)];
}

function mix(a, b, t) { return new THREE.Color(a).lerp(new THREE.Color(b), t); }

export function createPlate(canvas, labelHost, slabs, { reduceMotion = false } = {}) {
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
  } catch (e) {
    return null;
  }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  const root = new THREE.Group();
  scene.add(root);
  const camera = new THREE.OrthographicCamera(-4, 4, 4, -4, 0.1, 50);
  camera.position.set(5.2, 4.4, 6.6);

  // stack bottom to top; the last slab (.pk) is peeled up off the stack
  let y = 0;
  const items = slabs.map((s, i) => {
    const t = s.t;
    const peel = s.kind === 'pk' ? 0.55 : 0;
    const geo = new THREE.BoxGeometry(W, t, D);
    const mesh = new THREE.Mesh(geo, mats(PALETTE[s.kind === 'text' ? 'textEnc' : s.kind === 'pk' ? 'pk' : 'plain']));
    const baseY = y + t / 2 + peel;
    mesh.position.y = baseY;
    const edges = new THREE.LineSegments(new THREE.EdgesGeometry(geo), new THREE.LineBasicMaterial({ color: INK, transparent: true }));
    mesh.add(edges);
    root.add(mesh);
    y += t + GAP * (i === 0 ? 1.1 : 1);
    return { ...s, mesh, edges, baseY, height: t };
  });
  const top = y;
  camera.lookAt(0, top / 2 - 0.2, 0);

  const labels = items.map((it) => {
    const el = document.createElement('li');
    el.className = 'slab-label' + (it.kind === 'pk' ? ' is-pk' : '');
    el.innerHTML = `<b>${it.name}</b>${it.note ? `<span>${it.note}</span>` : ''}`;
    labelHost.appendChild(el);
    return el;
  });

  const state = { dec: 0, fade: 0 }, target = { dec: 0, fade: 0 };
  let yaw = 0, dirty = true, raf = 0;

  function resize() {
    const r = canvas.getBoundingClientRect();
    const w = Math.max(1, r.width), h = Math.max(1, r.height);
    renderer.setSize(w, h, false);
    const span = Math.max(top + 1.5, 3.9);
    const asp = w / h;
    // stack sits left of centre, the label column takes the right third
    camera.left = -span * asp * 0.46; camera.right = span * asp * 0.54; camera.top = span / 2 + 0.5; camera.bottom = -span / 2 + 0.5;
    camera.updateProjectionMatrix();
    dirty = true; schedule();
  }

  function apply() {
    items.forEach((it) => {
      if (it.kind === 'text') {
        const e = PALETTE.textEnc, d = PALETTE.textDec, t = state.dec;
        const cols = [mix(e.side, d.side, t), mix(e.side, d.side, t), mix(e.top, d.top, t), mix(e.top, d.top, t), mix(e.front, d.front, t), mix(e.front, d.front, t)];
        it.mesh.material.forEach((m, i) => m.color.copy(cols[i]));
      }
      if (it.kind === 'pk') {
        const o = 1 - state.fade * 0.82;
        it.mesh.material.forEach((m) => { m.opacity = o; });
        it.edges.material.opacity = o;
        it.mesh.position.y = it.baseY + state.fade * 0.2;
      }
    });
    root.rotation.y = yaw;
  }

  function placeLabels() {
    const r = canvas.getBoundingClientRect();
    const hostR = labelHost.getBoundingClientRect();
    const ox = r.left - hostR.left, oy = r.top - hostR.top;
    // rightmost screen corner of each slab, then one clear label column to the right of all of them
    const edge = items.map((it) => {
      const pts = [-D / 2, D / 2].map((z) => new THREE.Vector3(W / 2, it.mesh.position.y, z).applyMatrix4(root.matrixWorld).project(camera));
      const p = pts[0].x > pts[1].x ? pts[0] : pts[1];
      return { x: (p.x * 0.5 + 0.5) * r.width + ox, y: (-p.y * 0.5 + 0.5) * r.height + oy };
    });
    const col = Math.max(...edge.map((e) => e.x)) + 36;
    items.forEach((it, i) => {
      labels[i].style.transform = `translate(${Math.round(col)}px, ${Math.round(edge[i].y - 9)}px)`;
      labels[i].style.setProperty('--lead', `${Math.round(col - edge[i].x - 4)}px`);
    });
  }

  function frame() {
    raf = 0;
    const k = reduceMotion ? 1 : 0.16;
    for (const key of ['dec', 'fade']) {
      const d = target[key] - state[key];
      state[key] = Math.abs(d) < 0.002 ? target[key] : state[key] + d * k;
      if (state[key] !== target[key]) dirty = true;
    }
    apply();
    root.updateMatrixWorld(true);
    renderer.render(scene, camera);
    placeLabels();
    if (dirty) { dirty = false; schedule(); }
  }
  function schedule() { if (!raf) raf = requestAnimationFrame(frame); }

  // drag to turn the plate a little
  let drag = null;
  canvas.addEventListener('pointerdown', (e) => { drag = { x: e.clientX, yaw }; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointermove', (e) => {
    if (!drag) return;
    yaw = Math.max(-0.7, Math.min(0.7, drag.yaw + (e.clientX - drag.x) / 260));
    dirty = true; schedule();
  });
  const end = () => { drag = null; };
  canvas.addEventListener('pointerup', end); canvas.addEventListener('pointercancel', end);

  new ResizeObserver(resize).observe(canvas);
  resize();

  return {
    set({ decrypted, stubGone }) {
      target.dec = decrypted ? 1 : 0; target.fade = stubGone ? 1 : 0;
      dirty = true; schedule();
    },
  };
}
