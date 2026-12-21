import { load, board } from './board.js';

const host = document.getElementById('board');
load('../results/matrix.json').then((d) => board(host, d)).catch((e) => {
  host.textContent = `could not read the results (${e.message}). serve the repo root and open /web/: python3 -m http.server 8080`;
});
