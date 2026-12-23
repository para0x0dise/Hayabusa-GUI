<script lang="ts">
  import { call, download } from '../lib/api';
  import { app, toast, prefs, shared } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtBytes } from '../lib/format';

  let useRange = $state(true);
  let minLevel = $state(2);
  let includeEvents = $state(false);
  let title = $state('');
  let busy = $state('');
  let results: any[] = $state([]);
  let iocText = $state('');
  let preview: any = $state(null);

  /** server installation: reports are written on the server, so the browser fetches a copy */
  const remote = $derived(!!app.status?.server?.signin_command);
  const windows = $derived((app.status?.platform?.os ?? 'windows') === 'windows');
  const FORMATS = $derived([
    { id: 'html', label: 'HTML report', help: 'One self-contained, read-only file. Opens in any browser, no install.' },
    { id: 'pdf', label: 'PDF', help: `The HTML report printed to PDF with ${windows ? 'Microsoft Edge (installed with Windows)' : 'Chromium'}.` },
    { id: 'docx', label: 'Word (DOCX)', help: 'Narrative, links, detections and provenance as a Word document.' },
    { id: 'csv', label: 'CSV timeline', help: 'Every detection; each row carries the Hayabusa version, rules commit and input file SHA-256.' },
    { id: 'json', label: 'JSON timeline', help: 'Detections, analyst-view links (and optionally raw events) with a provenance object.' },
    { id: 'ioc', label: 'IOC list', help: 'IPs and hashes of entities and processes tagged suspicious (or the list typed below).' },
    { id: 'sigma', label: 'Sigma rules from findings', help: 'IOC list converted to Sigma rules that Hayabusa can run.' },
  ]);
  async function run(fmt: string) {
    busy = fmt;
    try {
      const r: any = await call('export', { format: fmt, from_ts: useRange ? shared.range.from : null, to_ts: useRange ? shared.range.to : null, min_level: fmt === 'csv' || fmt === 'json' ? 0 : minLevel, include_events: includeEvents, title, iocs: fmt === 'ioc' || fmt === 'sigma' ? iocText : '' });
      results = [{ ...r, at: new Date().toISOString() }, ...results];
      if (remote && r.download) download(r.download);
      toast(`Exported ${fmt.toUpperCase()}: ${r.path}`, 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
    busy = '';
  }
  async function doPreview() {
    try {
      preview = await call('ioc.preview', { text: iocText });
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function saveList() {
    try {
      const r: any = await call('ioc.save', { text: iocText, name: 'iocs-' + new Date().toISOString().slice(0, 10) });
      toast(`Saved ${r.path}. Add it under "Add IOC list" on the Case page for the next analysis.`, 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
  }
</script>

<div class="col" style="max-width:1100px">
  <h2>Export</h2>
  <div class="panel">
    <div class="row">
      <label class="inline"><input type="checkbox" bind:checked={useRange} disabled={shared.range.from === null} /> selected range only {#if shared.range.from !== null}<span class="mut small">({fmtTs(shared.range.from, prefs.tz, false)} → {fmtTs(shared.range.to, prefs.tz, false)})</span>{/if}</label>
      <label class="inline" title="Lowest severity in reports (CSV/JSON always include all detections)">Report severity from <select bind:value={minLevel}>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}</option>{/each}</select></label>
      <label class="inline" title="HTML: append the raw events cited by the narrative. JSON: include up to 5,000 raw events."><input type="checkbox" bind:checked={includeEvents} /> include source events</label>
      <input type="text" placeholder="Report title (optional)" bind:value={title} style="width:260px" />
    </div>
    <div class="fmts">
      {#each FORMATS as f}
        <button class="btn fmt" disabled={!!busy} onclick={() => run(f.id)} title={f.help}><b>{busy === f.id ? 'Exporting…' : f.label}</b><span class="mut small">{f.help}</span></button>
      {/each}
    </div>
    <p class="mut small">Every export records the Hayabusa version and executable hash, the rules commit and rule-set hash, and the SHA-256 of every input file. Files are written to the case's <span class="mono">exports</span> folder{remote ? ' on the server and downloaded by this browser' : ''}.</p>
  </div>

  {#if results.length}
    <div class="panel">
      <h3>Exported</h3>
      <table class="grid small"><tbody>{#each results as r}<tr><td>{r.format}</td><td class="mono">{r.path}</td><td>{fmtBytes(r.bytes)}</td></tr>{/each}</tbody></table>
    </div>
  {/if}

  <div class="panel">
    <h3>IOC list → Sigma rules</h3>
    <p class="mut small">One IOC per line: an IP, CIDR, domain or MD5/SHA1/SHA256 hash, optionally <span class="mono">type,value,comment</span>. Leave empty to use entities and processes you tagged as suspicious. The same generator converts IOC lists at ingest so Hayabusa matches them.</p>
    <textarea rows="6" bind:value={iocText} placeholder={'10.0.0.66\n203.0.113.0/24\nevil-domain.example\nsha256,E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855,dropper'}></textarea>
    <div class="row" style="margin-top:6px">
      <button class="btn small" disabled={!iocText.trim()} onclick={doPreview}>Preview generated rules</button>
      <button class="btn small" disabled={!iocText.trim()} onclick={saveList}>Save as IOC list for the next analysis</button>
    </div>
    {#if preview}
      <div class="small" style="margin-top:6px">{Object.entries(preview.counts).map(([k, v]) => `${v} ${k}`).join(', ')} → {preview.rules.length} rule file(s)</div>
      {#each preview.rules as r}<details><summary class="mono small">{r.file}</summary><pre class="json">{r.yaml}</pre></details>{/each}
    {/if}
  </div>
</div>

<style>
  .fmts { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 8px; margin: 12px 0; }
  .fmt { display: flex; flex-direction: column; align-items: flex-start; gap: 3px; text-align: left; white-space: normal; padding: 8px 10px; }
</style>
