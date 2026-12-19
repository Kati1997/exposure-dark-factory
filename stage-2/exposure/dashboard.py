"""The operations dashboard: one self-contained HTML page served at /dashboard."""


class HtmlPage(str):
    """Marks a response body that is HTML rather than JSON."""


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
  body { font-family: sans-serif; margin: 1.5rem; }
  [hidden] { display: none !important; }
  .error { color: #a00; margin: .5rem 0; }
  .summary span.field { margin-right: 1.5rem; }
  table, .rows { margin-top: 1rem; }
  .row { display: flex; gap: 1rem; padding: .2rem 0; border-bottom: 1px solid #ddd; }
  .row span { min-width: 8rem; }
</style>
</head>
<body>
<h1>Exposure</h1>
<div>
  <input data-testid="dashboard-token" id="token" type="password" placeholder="ops token">
  <button data-testid="dashboard-open" id="open" type="button">Open</button>
  <button data-testid="dashboard-refresh" id="refresh" type="button">Refresh</button>
</div>
<div class="error" data-testid="dashboard-error" id="error" hidden></div>
<div class="summary" id="summary" hidden>
  <span class="field">Day <b data-testid="summary-day"></b></span>
  <span class="field">Open <b data-testid="summary-open-exposures"></b></span>
  <span class="field">Overdue <b data-testid="summary-overdue"></b></span>
  <span class="field">Exploited open <b data-testid="summary-exploited-open"></b></span>
  <span class="field">Risk <b data-testid="summary-risk"></b></span>
</div>
<div>
  <label>Ecosystem
    <select data-testid="exposures-ecosystem" id="ecosystem">
      <option value="">all</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<div class="rows" data-testid="exposures" id="exposures"></div>
<script>
(function () {
  var lastToken = null;
  var sequence = 0;
  var $ = function (id) { return document.getElementById(id); };

  function field(name, value) {
    document.querySelector('[data-testid="' + name + '"]').textContent = String(value);
  }

  function showError(message) {
    $('summary').hidden = true;
    $('exposures').textContent = '';
    $('error').textContent = message;
    $('error').hidden = false;
  }

  function span(testid, text) {
    var el = document.createElement('span');
    el.setAttribute('data-testid', testid);
    el.textContent = text;
    return el;
  }

  function stateOf(exposure) {
    return exposure.exploited ? 'exploited' : (exposure.overdue ? 'overdue' : 'open');
  }

  function renderRow(exposure) {
    var id = 'exposure-' + exposure.deployment_id + '/' + exposure.advisory_id;
    var row = document.createElement('div');
    row.className = 'row';
    row.setAttribute('data-testid', id);
    row.appendChild(span(id + '-package', exposure.ecosystem + ' ' + exposure.package));
    row.appendChild(span(id + '-version', exposure.version));
    row.appendChild(span(id + '-due', String(exposure.fix_by)));
    row.appendChild(span(id + '-state', stateOf(exposure)));
    return row;
  }

  function render(summary, exposures) {
    field('summary-day', summary.day);
    field('summary-open-exposures', summary.open_exposures);
    field('summary-overdue', summary.overdue);
    field('summary-exploited-open', summary.exploited_open);
    field('summary-risk', summary.risk);
    var container = $('exposures');
    container.textContent = '';
    exposures.exposures.forEach(function (e) { container.appendChild(renderRow(e)); });
    $('error').hidden = true;
    $('summary').hidden = false;
  }

  function get(path, token) {
    return fetch(path, { headers: { Authorization: 'Bearer ' + token } }).then(function (r) {
      if (!r.ok) { throw new Error('request failed: ' + r.status); }
      return r.json();
    });
  }

  function load() {
    var mine = ++sequence;
    var query = '?limit=50';
    if ($('ecosystem').value) { query += '&ecosystem=' + encodeURIComponent($('ecosystem').value); }
    Promise.all([get('/summary', lastToken), get('/exposures' + query, lastToken)])
      .then(function (results) { if (mine === sequence) { render(results[0], results[1]); } })
      .catch(function (err) { if (mine === sequence) { showError(err.message); } });
  }

  $('open').addEventListener('click', function () {
    lastToken = $('token').value;
    load();
  });
  $('refresh').addEventListener('click', function () {
    if (lastToken !== null) { load(); }
  });
  $('ecosystem').addEventListener('change', function () {
    if (lastToken !== null) { load(); }
  });
})();
</script>
</body>
</html>
"""
