(() => {
  const outcome = document.querySelector('.outcome');
  const decisions = {
    enforce: document.querySelector('#decision').textContent,
    observe: 'mir4ge recorded the ban in dry-run mode. All follow-ups reached the backend and returned 404.',
    exact: 'NGINX served two local 404s per IP. All follow-ups reached the backend and returned 404.'
  };
  const dots = outcome.querySelector('.dots');
  for (let i = 0; i < 98; i++) dots.append(document.createElement('span'));

  function select(selector, update) {
    const buttons = document.querySelectorAll(selector);
    for (const button of buttons) {
      button.addEventListener('click', () => {
        for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
        update(button.dataset);
      });
    }
  }

  select('button[data-mode]', ({mode}) => {
    outcome.dataset.mode = mode;
    document.querySelector('#blocked').textContent = mode === 'enforce' ? '9,800' : '0';
    document.querySelector('#forwarded').textContent = mode === 'enforce' ? '0' : '9,800';
    document.querySelector('#decision').textContent = decisions[mode];
  });

  function showPanel() {
    const {work} = document.querySelector('button[data-work][aria-pressed=true]').dataset;
    const {cpu} = document.querySelector('button[data-cpu][aria-pressed=true]').dataset;
    for (const panel of document.querySelectorAll('.measure')) {
      panel.hidden = panel.dataset.work !== work || panel.dataset.cpu !== cpu;
    }
  }
  select('button[data-work]', showPanel);
  select('button[data-cpu]', showPanel);
  showPanel();

  const details = document.querySelector('details');
  let wasOpen;
  window.addEventListener('beforeprint', () => {
    wasOpen = details.open;
    details.open = true;
  });
  window.addEventListener('afterprint', () => { details.open = wasOpen; });
  document.querySelector('#print').addEventListener('click', () => window.print());
  for (const control of document.querySelectorAll('.outcome .switch, .filters, #print')) {
    control.hidden = false;
  }
})();
