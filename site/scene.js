// the landing page scene: a PE as a stack of section slabs on an instrument turntable. procedural, no models, no textures.
// scroll drives it: the stack opens up (the five layers), the beacons light in order, the text slab goes from noise to
// structure, a brass cut falls to the tail jump, the packer stub lifts away and the stack closes on the recovered program.
import * as THREE from './vendor/three.module.min.js';

const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const canvas = document.getElementById('scene'), story = document.getElementById('story');
const chapters = [...document.querySelectorAll('.ch')], beacons = [...document.querySelectorAll('#beacons li')];
const hint = document.querySelector('.scrollhint');

let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' }); }
catch (e) { renderer = null; }
if (!renderer) document.documentElement.classList.add('no-gl'); else boot();

function boot() {
  const C = { bone: 0xb9ad96, ember: 0xe4572e, sage: 0xa9c590, brass: 0xd4a64a, side: 0x32261b, front: 0x261b13 };
  const W = 3.4, D = 1.7, GAP0 = 0.035, GAP1 = 0.33;
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(27, 1, 0.1, 60);
  const root = new THREE.Group(); scene.add(root);

  // top face: a hex-dump field. high entropy is flickering noise in ember, low entropy is aligned rows with runs of empty cells in sage.
  const topFrag = `
    uniform float uT, uEnt, uSeed, uAlpha; uniform vec3 uCol, uHot; varying vec2 vUv;
    float h(vec2 p){ return fract(sin(dot(p, vec2(127.1, 311.7)) + uSeed) * 43758.5453); }
    void main(){
      vec2 g = vec2(46.0, 22.0), c = floor(vUv * g), f = fract(vUv * g);
      float glyph = smoothstep(0.05, 0.16, f.x) * (1.0 - smoothstep(0.62, 0.86, f.x)) * smoothstep(0.1, 0.22, f.y) * (1.0 - smoothstep(0.6, 0.82, f.y));
      float noise = h(c + floor(uT * 3.0) * 0.37);
      float row = step(0.5, h(vec2(c.y, 3.0)));
      float run = step(0.3, h(vec2(mod(c.x, 7.0), c.y * 0.5)));
      float structure = row * run * (0.55 + 0.45 * h(vec2(mod(c.x, 3.0), c.y)));
      float v = mix(structure, noise, uEnt);
      vec3 base = vec3(0.075, 0.057, 0.045);
      vec3 ink = mix(uCol, uHot, uEnt);
      vec3 col = mix(base, ink, clamp(v * glyph * 1.15, 0.0, 1.0));
      col += ink * 0.05 * (1.0 - abs(vUv.x - 0.5) * 1.6);
      gl_FragColor = vec4(col, uAlpha);
    }`;
  const vert = 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }';

  const defs = [
    { n: 'reloc', t: 0.13, col: C.bone, hot: C.bone, ent: 0.12, seed: 6.0 },
    { n: 'tls', t: 0.1, col: C.bone, hot: C.bone, ent: 0.1, seed: 5.0 },
    { n: 'idata', t: 0.22, col: C.sage, hot: C.ember, ent: 'idata', seed: 4.0 },
    { n: 'data', t: 0.16, col: C.bone, hot: C.bone, ent: 0.15, seed: 3.0 },
    { n: 'rdata', t: 0.2, col: C.bone, hot: C.bone, ent: 0.1, seed: 2.0 },
    { n: 'text', t: 0.58, col: C.sage, hot: C.ember, ent: 'text', seed: 1.0 },
    { n: 'pk', t: 0.22, col: C.ember, hot: C.ember, ent: 0.95, seed: 7.0, stub: true },
  ];
  const slabs = defs.map((d) => {
    const top = new THREE.ShaderMaterial({ vertexShader: vert, fragmentShader: topFrag, transparent: true,
      uniforms: { uT: { value: 0 }, uEnt: { value: 0.5 }, uSeed: { value: d.seed }, uAlpha: { value: 1 }, uCol: { value: new THREE.Color(d.col) }, uHot: { value: new THREE.Color(d.hot) } } });
    const side = new THREE.MeshBasicMaterial({ color: d.stub ? 0x3a1710 : C.side, transparent: true });
    const front = new THREE.MeshBasicMaterial({ color: d.stub ? 0x4a1c12 : C.front, transparent: true });
    const geo = new THREE.BoxGeometry(W, d.t, D);
    const mesh = new THREE.Mesh(geo, [side, side, top, side, front, front]);
    const edges = new THREE.LineSegments(new THREE.EdgesGeometry(geo), new THREE.LineBasicMaterial({ color: d.stub ? C.ember : 0xece2cf, transparent: true, opacity: d.stub ? 0.7 : 0.3 }));
    mesh.add(edges); root.add(mesh);
    return { ...d, mesh, top, side, front, edges, edgeOp: d.stub ? 0.7 : 0.3 };
  });
  const bySlab = Object.fromEntries(slabs.map((s) => [s.n, s]));

  // the cut: a thin brass plate that falls onto the text slab at the tail jump
  const beamMat = new THREE.MeshBasicMaterial({ color: C.brass, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false });
  const beam = new THREE.Mesh(new THREE.BoxGeometry(W + 0.7, 0.012, D + 0.7), beamMat);
  const haloMat = new THREE.MeshBasicMaterial({ color: C.brass, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false });
  const halo = new THREE.Mesh(new THREE.BoxGeometry(W + 0.9, 0.12, D + 0.9), haloMat);
  root.add(beam, halo);

  // turntable: measuring ring with ticks, and a soft contact shadow
  const stage = new THREE.Group(); scene.add(stage);
  const ringMat = new THREE.MeshBasicMaterial({ color: 0xece2cf, transparent: true, opacity: 0.16, side: THREE.DoubleSide });
  for (const r of [3.7, 4.5]) { const m = new THREE.Mesh(new THREE.RingGeometry(r, r + 0.012, 160), ringMat); m.rotation.x = -Math.PI / 2; stage.add(m); }
  const tp = []; for (let i = 0; i < 120; i++) { const a = (i / 120) * Math.PI * 2, r0 = 3.7, r1 = i % 10 === 0 ? 4.5 : i % 5 === 0 ? 4.18 : 3.94; tp.push(Math.cos(a) * r0, 0, Math.sin(a) * r0, Math.cos(a) * r1, 0, Math.sin(a) * r1); }
  const tg = new THREE.BufferGeometry(); tg.setAttribute('position', new THREE.Float32BufferAttribute(tp, 3));
  const ticks = new THREE.LineSegments(tg, new THREE.LineBasicMaterial({ color: 0xece2cf, transparent: true, opacity: 0.2 })); stage.add(ticks);
  const sc = document.createElement('canvas'); sc.width = sc.height = 256; const sx = sc.getContext('2d');
  const gr = sx.createRadialGradient(128, 128, 8, 128, 128, 126); gr.addColorStop(0, 'rgba(0,0,0,.75)'); gr.addColorStop(1, 'rgba(0,0,0,0)'); sx.fillStyle = gr; sx.fillRect(0, 0, 256, 256);
  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(9, 9), new THREE.MeshBasicMaterial({ map: new THREE.CanvasTexture(sc), transparent: true, depthWrite: false }));
  shadow.rotation.x = -Math.PI / 2; shadow.position.y = 0.002; stage.add(shadow);

  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const sm = (a, b, x) => { const t = clamp((x - a) / (b - a)); return t * t * (3 - 2 * t); };
  const lerp = (a, b, t) => a + (b - a) * t;

  let vw = 0, vh = 0, desk = true, cur = 0, ptrX = 0, ptrY = 0, tx = 0, ty = 0, running = false, last = 0;
  function resize() {
    vw = innerWidth; vh = innerHeight; desk = vw > 800;
    renderer.setSize(vw, vh, false); camera.aspect = vw / vh;
    camera.position.set(0, desk ? 4.6 : 5.2, desk ? 13.6 : 16.5); camera.lookAt(0, desk ? 0.0 : -0.2, 0);
    camera.updateProjectionMatrix();
    const s = desk ? 1 : 0.8; root.scale.setScalar(s); stage.scale.setScalar(s);
    const ox = desk ? Math.min(2.2, vw / 640) : 0, oy = desk ? 0 : 1.35;
    root.userData.ox = ox; root.userData.oy = oy;
  }

  const v3 = new THREE.Vector3();
  function project(obj, dx, dy, dz) { v3.set(dx, dy, dz); obj.localToWorld(v3); v3.project(camera); return [(v3.x * 0.5 + 0.5) * vw, (-v3.y * 0.5 + 0.5) * vh]; }

  function layout(p, time) {
    const e = sm(0.12, 0.34, p) * (1 - sm(0.76, 0.93, p));
    const gap = lerp(GAP0, GAP1, e);
    let y = 0; const tops = {};
    for (const s of slabs) { s.base = y; s.mesh.position.y = y + s.t / 2; y += s.t + gap; tops[s.n] = y - gap; }
    const height = y - gap;
    // the stub sits on top, lifts slightly while the layers open, then flies off once the jump is taken
    const stub = bySlab.pk, lift = sm(0.06, 0.2, p) * 0.45 + sm(0.76, 0.96, p) * 4.2;
    stub.mesh.position.y += lift;
    const stubA = 1 - sm(0.8, 0.95, p);
    stub.top.uniforms.uAlpha.value = stubA; stub.side.opacity = stubA; stub.front.opacity = stubA; stub.edges.material.opacity = stub.edgeOp * stubA; stub.mesh.visible = stubA > 0.01;
    // entropy: the text slab is decrypted between the S2 and S3 beacons, the import slab just before it
    bySlab.text.top.uniforms.uEnt.value = 1 - sm(0.5, 0.7, p);
    bySlab.idata.top.uniforms.uEnt.value = 1 - sm(0.52, 0.62, p);
    for (const s of slabs) { s.top.uniforms.uT.value = reduce ? 3 : time; s.top.uniforms.uEnt.value = typeof s.ent === 'number' ? (s.stub ? 0.95 : s.ent) : s.top.uniforms.uEnt.value; }
    // the cut
    const bt = sm(0.6, 0.76, p), by = lerp(height + 1.6, tops.text + 0.02, bt), ba = sm(0.58, 0.64, p) * (1 - sm(0.84, 0.93, p));
    beam.position.y = by; halo.position.y = by; beamMat.opacity = ba * 0.55; haloMat.opacity = ba * 0.07;
    const tx_ = bySlab.text.edges.material; tx_.color.set(0xece2cf).lerp(new THREE.Color(C.sage), sm(0.7, 0.85, p)); tx_.opacity = lerp(0.3, 0.9, sm(0.7, 0.85, p));
    // pose: whole stack centred on the turntable axis, slowly turned
    const spin = lerp(-0.62, 0.55, sm(0, 1, p)) + (reduce ? 0 : ptrX * 0.16);
    root.rotation.y = spin; stage.rotation.y = spin * 0.4;
    const ry = -height / 2 + root.userData.oy;
    root.position.set(root.userData.ox, ry, 0); stage.position.set(root.userData.ox, ry, 0);
    root.rotation.x = reduce ? 0 : ptrY * 0.05;
    root.updateMatrixWorld(true);
    // beacon labels follow their slab
    for (const li of beacons) {
      const k = li.dataset.slab, at = +li.dataset.at, on = p >= at;
      let x, yy;
      if (k === 'beam') [x, yy] = project(root, -W / 2 - 0.2, by, D / 2); else [x, yy] = project(root, -W / 2 - 0.2, bySlab[k].mesh.position.y, D / 2);
      const vis = sm(0.4, 0.46, p) * (1 - sm(0.76, 0.84, p));
      li.style.transform = `translate(${x.toFixed(1)}px, ${(yy - 8).toFixed(1)}px) translateX(-100%)`;
      li.style.opacity = (vis * (on ? 1 : 0.45)).toFixed(2); li.classList.toggle('lit', on);
    }
  }

  function chapterState(p) { chapters.forEach((c) => c.classList.toggle('on', p >= +c.dataset.from && p < +c.dataset.to)); }
  function progress() { const r = story.getBoundingClientRect(); return clamp(-r.top / Math.max(1, r.height - vh)); }

  function frame(now) {
    if (!running) return;
    const target = progress(); cur = reduce ? target : cur + (target - cur) * 0.085;
    if (Math.abs(target - cur) < 0.0002) cur = target;
    tx += (ptrX - tx) * 0.06; ty += (ptrY - ty) * 0.06;
    layout(cur, now / 1000); chapterState(target);
    if (hint) hint.style.opacity = target < 0.02 ? 1 : 0;
    renderer.render(scene, camera);
    if (reduce) { running = false; return; }
    requestAnimationFrame(frame);
  }
  function start() { if (running) return; running = true; requestAnimationFrame(frame); }

  addEventListener('resize', () => { resize(); if (reduce) { running = false; start(); } });
  if (!reduce) addEventListener('pointermove', (ev) => { ptrX = ev.clientX / innerWidth - 0.5; ptrY = ev.clientY / innerHeight - 0.5; }, { passive: true });
  if (reduce) addEventListener('scroll', () => { running = false; start(); }, { passive: true });
  new IntersectionObserver((en) => { if (en[0].isIntersecting) start(); else running = false; }, { threshold: 0 }).observe(story);
  document.addEventListener('visibilitychange', () => { if (document.hidden) running = false; else start(); });
  resize(); cur = progress(); start();
}
