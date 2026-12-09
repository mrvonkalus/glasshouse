/** Small live launcher. Report inspection reuses the Stage A standalone viewer. */
export function renderLiveShell(token: string): string {
  const script = `
(() => {
  const token = ${JSON.stringify(token)};
  const preset = document.getElementById('preset');
  const runButton = document.getElementById('run');
  const cancelButton = document.getElementById('cancel');
  const bundleButton = document.getElementById('bundle');
  const status = document.getElementById('status');
  const events = document.getElementById('events');
  const reportLink = document.getElementById('report-link');
  const viewLink = document.getElementById('view-link');
  const storageKey = 'glasshouse-stage-b-execution';
  let activeId = null;
  let stream = null;
  let bundleUrl = null;
  let lastSequence = -1;

  function rememberRun(id) {
    try { sessionStorage.setItem(storageKey, id); } catch { /* Storage can be disabled. */ }
  }
  function forgetRun() {
    try { sessionStorage.removeItem(storageKey); } catch { /* Storage can be disabled. */ }
  }

  function state(message) { status.textContent = message; }
  function append(message) {
    const item = document.createElement('li');
    item.textContent = message;
    events.append(item);
    while (events.children.length > 120) events.firstChild.remove();
  }
  function finish(message, completed) {
    state(message);
    runButton.disabled = false;
    cancelButton.disabled = true;
    bundleButton.disabled = !completed;
    if (stream) { stream.close(); stream = null; }
    if (completed && activeId) {
      const suffix = '?token=' + encodeURIComponent(token);
      reportLink.href = '/api/runs/' + activeId + '/report' + suffix;
      viewLink.href = '/api/runs/' + activeId + '/view' + suffix;
      reportLink.hidden = false;
      viewLink.hidden = false;
    }
  }
  async function request(url, method, body) {
    const response = await fetch(url, {
      method,
      headers: {'X-Glasshouse-Token': token, ...(body === undefined ? {} : {'Content-Type': 'application/json'})},
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({error: 'Request failed'}));
      throw new Error(error.error || 'Request failed');
    }
    return response;
  }
  async function checkRunStatus(currentStream) {
    if (!activeId || stream !== currentStream) return;
    try {
      const response = await fetch('/api/runs/' + activeId + '/status?token=' + encodeURIComponent(token), {cache: 'no-store'});
      if (stream !== currentStream) return;
      if (response.status === 404 || response.status === 403) {
        forgetRun();
        finish('This run is no longer available in the local service.', false);
        return;
      }
      if (!response.ok) return;
      const result = await response.json();
      if (stream !== currentStream) return;
      if (result.status === 'completed') finish('Run complete. Inspect the report or download its evidence bundle.', true);
      else if (result.status !== 'running') finish('Run ended: ' + (result.error?.message || result.status), false);
    } catch { /* EventSource will reconnect after a transient network failure. */ }
  }
  function attachStream(url) {
    if (stream) stream.close();
    const currentStream = new EventSource(url);
    stream = currentStream;
    currentStream.onopen = () => {
      if (stream === currentStream) state('Connected. The built-in adapter computes in a batch.');
    };
    for (const type of ['run-started', 'progress', 'witness-found', 'run-completed', 'run-failed']) {
      currentStream.addEventListener(type, event => {
        if (stream !== currentStream) return;
        const entry = JSON.parse(event.data);
        if (entry.sequence <= lastSequence) return;
        lastSequence = entry.sequence;
        if (type === 'run-started') append('Run started: ' + entry.runId);
        if (type === 'progress') append('Completed ' + entry.checked + ' of ' + entry.total + ' checked cases.');
        if (type === 'witness-found') append('Witness: ' + entry.witness.title + ' (' + entry.witness.classificationId + ')');
        if (type === 'run-completed') { append('Run completed: ' + entry.report.summary.evaluations + ' evaluations.'); finish('Run complete. Inspect the report or download its evidence bundle.', true); }
        if (type === 'run-failed') { append('Run failed: ' + entry.error.message); finish('Run ended: ' + entry.error.message, false); }
      });
    }
    currentStream.onerror = () => {
      if (stream !== currentStream) return;
      state('Event connection interrupted; reconnecting to the saved run…');
      void checkRunStatus(currentStream);
    };
  }
  runButton.addEventListener('click', async () => {
    runButton.disabled = true;
    cancelButton.disabled = true;
    bundleButton.disabled = true;
    reportLink.hidden = true;
    viewLink.hidden = true;
    events.replaceChildren();
    activeId = null;
    lastSequence = -1;
    state('Starting built-in adapter…');
    try {
      const response = await request('/api/runs', 'POST', {preset: preset.value});
      const data = await response.json();
      activeId = data.executionId;
      rememberRun(activeId);
      cancelButton.disabled = false;
      state('Running in a bounded child process. This adapter computes in a batch.');
      attachStream(data.eventsUrl);
    } catch (error) { finish(error.message || String(error), false); }
  });
  cancelButton.addEventListener('click', async () => {
    if (!activeId) return;
    cancelButton.disabled = true;
    state('Cancelling child process…');
    try { await request('/api/runs/' + activeId, 'DELETE'); }
    catch (error) { state(error.message || String(error)); cancelButton.disabled = false; }
  });
  bundleButton.addEventListener('click', async () => {
    if (!activeId) return;
    bundleButton.disabled = true;
    state('Building evidence bundle in memory…');
    try {
      const response = await request('/api/runs/' + activeId + '/bundle', 'POST');
      const blob = await response.blob();
      if (bundleUrl) URL.revokeObjectURL(bundleUrl);
      bundleUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = bundleUrl;
      link.download = 'glasshouse-run-' + activeId + '.tar.gz';
      link.click();
      state('Evidence bundle downloaded.');
    } catch (error) { state(error.message || String(error)); }
    finally { bundleButton.disabled = false; }
  });
  try {
    const saved = sessionStorage.getItem(storageKey);
    if (saved && /^[0-9a-f]{32}$/.test(saved)) {
      activeId = saved;
      runButton.disabled = true;
      cancelButton.disabled = false;
      state('Reattaching to the last run in this browser session…');
      attachStream('/api/runs/' + activeId + '/events?token=' + encodeURIComponent(token));
    }
  } catch { /* Storage can be disabled. */ }
})();
`
  const css = `
*{box-sizing:border-box}body{margin:0;background:#f4f7f6;color:#1b303a;font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:780px;margin:0 auto;padding:48px 24px 80px}h1{font-size:clamp(2rem,5vw,3.3rem);line-height:1.1;letter-spacing:-.04em;margin:0 0 10px}.eyebrow{color:#087f73;font-size:.75rem;font-weight:800;letter-spacing:.13em;text-transform:uppercase}.lede{color:#4b6570;margin:0 0 30px}.card{background:#fff;border:1px solid #d3e0e0;border-radius:17px;padding:26px;margin:0 0 20px;box-shadow:0 7px 25px #143a4210}label{display:block;font-weight:700;margin-bottom:8px}select,button{font:inherit}select{width:100%;padding:12px;border:1px solid #9bb6b8;border-radius:9px;background:#fff;color:#1b303a}.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px}button,.link{border:1px solid #13434c;border-radius:9px;background:#13434c;color:#fff;padding:10px 16px;font-weight:750;text-decoration:none;cursor:pointer}button.secondary,.link{background:#fff;color:#13434c}button:disabled{opacity:.48;cursor:not-allowed}button:focus-visible,select:focus-visible,a:focus-visible{outline:3px solid #ce7c24;outline-offset:3px}#status{font-weight:700}ol{max-height:340px;overflow:auto;padding-left:24px}li{padding:4px 0;overflow-wrap:anywhere}.hint{font-size:.88rem;color:#536c75}.links{display:flex;gap:12px;flex-wrap:wrap;margin-top:14px}[hidden]{display:none!important}@media(max-width:540px){main{padding:28px 14px}.card{padding:20px}.actions button{flex:1}}
`
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Live Workbench · Glasshouse</title><style>${css}</style></head><body><main><p class="eyebrow">Glasshouse · local workbench</p><h1>Run a built-in experiment</h1><p class="lede">The live service runs on 127.0.0.1. Results open in the same read-only Guided and Advanced viewer as saved reports.</p><section class="card" aria-labelledby="setup-title"><h2 id="setup-title">Experiment preset</h2><label for="preset">Choose a built-in adapter</label><select id="preset"><option value="glob">Glob middleware drift · 20,000 cases per profile</option><option value="cidr">CIDR/IP differential · 221 curated cases</option></select><p class="hint">CIDR skips optional Python and Go oracle checks in this bounded preset. The report records their unavailable status.</p><div class="actions"><button type="button" id="run">Run experiment</button><button type="button" id="cancel" class="secondary" disabled>Cancel</button><button type="button" id="bundle" class="secondary" disabled>Download evidence bundle</button></div><div class="links"><a id="report-link" class="link" hidden>View JSON report</a><a id="view-link" class="link" target="_blank" rel="noopener noreferrer" hidden>Open Guided / Advanced viewer</a></div></section><section class="card" aria-labelledby="events-title"><h2 id="events-title">Run events</h2><p id="status" role="status" aria-live="polite">Ready to run.</p><ol id="events" aria-label="Validated run events" aria-live="polite"></ol><p class="hint">The current adapters compute in a batch. Progress and witness events arrive when that computation finishes; no intermediate progress is inferred.</p></section></main><script>${script}</script></body></html>`
}
