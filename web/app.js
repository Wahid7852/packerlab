import { load, board } from './board.js';

const host = document.getElementById('board');
load('../results/matrix.json').then((d) => board(host, d)).catch((e) => {
  host.innerHTML = '<h3>the results did not load.</h3><p class="why"></p><p class="why"><button type="button" class="retry">try again</button></p>';
  host.querySelector('.why').textContent = location.protocol === 'file:' ? 'this page cannot read files from disk. run python3 -m http.server 8080 in the repo folder, then open localhost:8080/web/' : `the server said: ${e.message}. check your connection, or that results/matrix.json exists.`;
  host.querySelector('.retry').onclick = () => location.reload();
});
