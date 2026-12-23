<script lang="ts">
  import { onMount } from 'svelte';
  import { call } from '../lib/api';
  import { app, go, refreshStatus, toast, load as loadData, prefs } from '../lib/state.svelte';
  import { fmtTs, fmtNum, fmtBytes, fmtDur, fmtEta, jsonOr } from '../lib/format';
  import PathPicker from '../components/PathPicker.svelte';
  import RulesPrompt from '../components/RulesPrompt.svelte';
  import EvidenceUpload from '../components/EvidenceUpload.svelte';

  // New case: the name becomes the folder name (<location>\<name>.case); the location is remembered.
  let newName = $state('');
  let caseRoot = $state((() => { try { return localStorage.getItem('soc.caseRoot') ?? ''; } catch { return ''; } })());
  // characters Windows does not allow in a folder name become '-'; none at either end (no trailing dot or space)
  const folderName = $derived(newName.trim().replace(/[<>:"/\\|?*\x00-\x1f]+/g, '-').replace(/^[-. ]+|[-. ]+$/g, ''));
  // the server's side of the paths: Linux (a server installation) or Windows
  const windows = $derived((app.status?.platform?.os ?? 'windows') === 'windows');
  const sep = $derived(app.status?.platform?.sep ?? '\\');
  // a server installation says where its cases live; a location chosen before wins
  $effect(() => {
    const d = app.status?.platform?.cases_root;
    if (d && !caseRoot && !rootTouched) caseRoot = d;
  });
  let rootTouched = $state(false);
  // evidence can be sent from this browser (server installations)
  const uploads = $derived(!!app.status?.platform?.uploads);
  let uploading = $state(false);
  let uploader: EvidenceUpload | undefined = $state();
  const newDir = $derived.by(() => {
    const root = caseRoot.trim();
    if (!root || !folderName) return '';
    return (/[\\/]$/.test(root) ? root : root + sep) + folderName + '.case';
  });
  // Storage advice: which drive the location is on (NVMe / SSD / hard disk / USB / network), its free space,
  // the faster drives of this computer and the size of the chosen evidence. Asked again shortly after changes.
  let storage: any = $state(null);
  let storageTimer: ReturnType<typeof setTimeout> | undefined;
  let storageSeq = 0;
  $effect(() => {
    const path = caseRoot.trim();
    const evidence = [...inputs];
    if (caseOpen) return;
    clearTimeout(storageTimer);
    storageTimer = setTimeout(async () => {
      const my = ++storageSeq;
      try {
        const s = await call('fs.storage', { path, evidence });
        if (my === storageSeq) storage = s;
      } catch {
        if (my === storageSeq) storage = null;
      }
    }, 350);
  });
  const target = $derived(caseRoot.trim() ? (storage?.target ?? null) : null);
  const fastDrives = $derived(((storage?.drives ?? []) as any[]).filter((d) => d.fast).sort((a, b) => b.free_bytes - a.free_bytes));
  const evidenceBytes = $derived.by(() => (inputs.length ? Number(storage?.evidence_bytes ?? 0) : 0));
  const SLOW_ADVICE: Record<string, string> = {
    hdd: 'An analysis writes gigabytes of database and search index, and every page reads them back in small scattered pieces, which a hard disk does many times slower than an SSD. It works, only slower.',
    usb: 'USB drives are slower for a case database and can be unplugged in the middle of an analysis.',
    network: 'Network drives are slow for a case database and can disconnect in the middle of an analysis.',
    removable: 'Removable drives are slow for a case database and can be removed in the middle of an analysis.',
  };
  const driveName = (d: any) => `${d.root} ${d.label}${d.model ? ` (${d.model})` : ''}`;
  const normPath = (p: string) => (windows ? p.trim().replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase() : p.trim().replace(/\/+$/, ''));
  /** The evidence folder that would contain the new case folder (Hayabusa would then read the case's own files). */
  const evidenceAroundCase = $derived.by(() => (newDir ? inputs.find((i) => normPath(newDir).startsWith(normPath(i) + sep)) : undefined));
  let inputs: string[] = $state([]);
  let iocFiles: string[] = $state([]);
  let ruleDirs: string[] = $state([]);
  let hostFrom = $state('computer');
  let minLevel = $state('informational');
  let noisy = $state(false);
  let overview: any = $state(null);
  let skew: any = $state(null);
  let offsetEdit: Record<string, string> = $state({});
  let notes = $state('');
  let dragOver = $state(false);
  let showChanges = $state(false);

  const st = $derived(app.status);
  const caseOpen = $derived(!!st?.case);
  const prog = $derived(st?.progress);

  // Load the overview for whichever case is open. Keyed on (case folder, data version, run state): reopening
  // a case, finishing an analysis or changing offsets reloads it; only the newest request may write.
  let ovSeq = 0;
  async function loadOverview(dir: string) {
    const my = ++ovSeq;
    try {
      const [o, k] = await Promise.all([loadData('case.overview'), loadData('skew.report')]);
      if (my !== ovSeq || app.status?.case?.dir !== dir) return;
      overview = o;
      skew = k;
      notes = o.manifest.notes ?? '';
    } catch (e) {
      if (my === ovSeq && app.status?.case?.dir === dir) toast(String(e), 'error');
    }
  }
  let loadedKey = '';
  $effect(() => {
    const dir: string = st?.case?.dir ?? '';
    const running = !!prog?.running;
    const key = `${dir}|${app.dataVersion}|${running ? 'running' : prog?.phase ?? ''}`;
    if (!dir) {
      overview = null;
      skew = null;
      loadedKey = '';
      return;
    }
    if (running || key === loadedKey) return;
    loadedKey = key;
    loadOverview(dir);
  });


  function addInputs(p: string[]) {
    for (const x of p) if (!inputs.includes(x)) inputs.push(x);
  }
  // ---------- import of Hayabusa results (CSV / JSON)
  let impName = $state('');
  let impParent = $state('');
  let impFiles: string[] = $state([]);
  let impReport: any[] = $state([]);
  async function importNew() {
    const safe = impName.trim().replace(/[<>:"/\\|?*]+/g, '_');
    const dir = `${impParent.replace(/[\\/]+$/, '')}${sep}${safe}.case`;
    try {
      await call('case.import', { dir, name: impName.trim(), files: $state.snapshot(impFiles) });
      impFiles = [];
      await refreshStatus();
      toast('Importing: the case opens when the detections are loaded', 'info');
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function importIntoCase() {
    try {
      await call('case.import', { files: $state.snapshot(impFiles) });
      impFiles = [];
      await refreshStatus();
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function loadImportReport() {
    try {
      impReport = await call('case.import_report');
    } catch {
      impReport = [];
    }
  }
  $effect(() => {
    void app.dataVersion; void st?.case?.dir;
    if (st?.case) loadImportReport();
  });
  async function createCase() {
    if (!newDir || evidenceAroundCase) return;
    try {
      await call('case.create', { dir: newDir, name: newName.trim() });
      try { localStorage.setItem('soc.caseRoot', caseRoot.trim()); } catch { /* ignore */ }
      app.dataVersion++;
      const created = newDir;
      // evidence chosen with the case: straight on to the rules prompt, then the analysis. This form disappears as soon
      // as the case is open (the case has its own page): the evidence is handed over, or it would be lost with the form
      app.startWith = inputs.length ? $state.snapshot(inputs) : null;
      await refreshStatus();
      if (app.startWith) go('case'); // this window may have been on another page when the last case was closed elsewhere
      toast(`Case created: ${created}`, 'ok');
      newName = '';
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function openCase(dir: string) {
    try {
      await call('case.open', { dir });
      app.dataVersion++; // before the status refresh, so the overview loads once (for the new folder)
      await refreshStatus();
      overview = null;
      toast('Case opened', 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function closeCase() {
    await call('case.close');
    overview = null;
    await refreshStatus();
  }
  let askRules = $state(false);
  $effect(() => {
    if (!caseOpen || !app.startWith) return;
    inputs = app.startWith;
    app.startWith = null;
    start();
  });
  function start() {
    askRules = true; // ask which rules run before every analysis
  }
  async function run(cfg: { custom_rule_dirs: string[]; rule_packs: string[]; skip_anomaly: boolean; intel_providers: string[] }) {
    askRules = false;
    try {
      await call('ingest.start', { inputs, ioc_files: iocFiles, custom_rule_dirs: cfg.custom_rule_dirs, rule_packs: cfg.rule_packs, skip_anomaly: cfg.skip_anomaly, host_from: hostFrom, intel_providers: cfg.intel_providers, options: { min_level: minLevel, enable_noisy: noisy, enable_all_rules: true } });
      inputs = [];
      await refreshStatus();
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function live() {
    try {
      await call('live.collect', { host_from: 'computer', options: { min_level: minLevel, enable_noisy: noisy, enable_all_rules: true } });
      await refreshStatus();
    } catch (e) {
      const s = String(e);
      if (s.includes('needs_admin')) {
        if (confirm('Live collection needs administrator rights (the Security log is admin-only). Restart Hayabusa GUI as administrator now? A new browser tab opens when it is back.')) {
          try {
            await call('app.relaunch_elevated');
            toast('Restarting as administrator: accept the Windows prompt; a new tab opens when it is ready.', 'info');
          } catch (err) {
            toast(String(err), 'error');
          }
        } else toast('Run Hayabusa GUI as administrator to collect live logs.', 'error');
      } else toast(s, 'error');
    }
  }
  async function setOffset(host: string) {
    const v = offsetEdit[host];
    try {
      skew = await call('offsets.set', { host, offset_s: v === '' || v === undefined ? null : Number(v), note: 'set in Case view' });
      app.dataVersion++;
      toast(v ? `Offset for ${host} set to ${v} s; cross-host links recomputed` : `Offset for ${host} removed`, 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function saveNotes() {
    await call('case.set_notes', { notes });
    toast('Notes saved', 'ok');
  }
  const pct = $derived(prog?.phase === 'done' ? 100 : Math.floor(prog?.pct ?? 0));
  const STATE_ICON: Record<string, string> = { done: '✓', running: '●', pending: '○', failed: '✕' };
  const offsets = $derived(Object.fromEntries((skew?.offsets ?? []).map((o: any) => [o.host, o.offset_us])));
</script>

<div class="col" style="max-width:1300px">
  {#if !caseOpen}
    <div class="panel">
      <h2>Start</h2>
      <p class="mut">A case is a folder that holds the index, Hayabusa's output, the exact rule set used, and your notes and tags. Original evidence is only read.</p>
      <div class="grid2">
        <div class="col newcase">
          <h3>New case</h3>
          <div class="nstep">
            <span class="nlbl">1. Case name</span>
            <input type="text" placeholder="e.g. Example incident" bind:value={newName} aria-label="Case name" />
          </div>
          <div class="nstep">
            <span class="nlbl">2. Save the case in</span>
            {#if !target}
              <div class="small mut">
                Choose a folder on an <b>SSD or NVMe drive</b> if you can: analysis and every page are much faster than on a hard disk.
                {#if fastDrives.length}Fast drives on this computer:
                  {#each fastDrives as d}<button class="chip drive" onclick={() => (caseRoot = d.root + 'Hayabusa-Cases')} title="Save cases in {d.root}Hayabusa-Cases">{driveName(d)} · {fmtBytes(d.free_bytes)} free</button>{/each}
                {:else if storage?.drives?.length}This computer has no SSD; a hard disk works, only slower.{/if}
              </div>
            {/if}
            <div class="row nowrap">
              <input class="grow" type="text" placeholder="Folder for case files, e.g. {windows ? 'E:\\cases' : '/cases'} (not the evidence folder)" bind:value={caseRoot} oninput={() => (rootTouched = true)} aria-label="Case location" />
              <PathPicker label="Browse…" compact directory onpick={(p) => (caseRoot = p[0])} help="Choose the folder in which the case folder is created. Not the folder with the .evtx files." />
            </div>
            {#if target}
              {#if target.fast}
                <div class="small ok-text">✓ {driveName(target)}: good for cases · {fmtBytes(target.free_bytes)} free</div>
              {:else if SLOW_ADVICE[target.kind]}
                <div class="banner small">
                  <b>{driveName(target)}.</b> {SLOW_ADVICE[target.kind]}
                  {#if fastDrives.length}<div style="margin-top:4px">Faster on this computer:
                    {#each fastDrives as d}<button class="chip drive" onclick={() => (caseRoot = d.root + 'Hayabusa-Cases')} title="Save cases in {d.root}Hayabusa-Cases">{driveName(d)} · {fmtBytes(d.free_bytes)} free</button>{/each}</div>{/if}
                </div>
              {:else}
                <div class="small mut">{driveName(target)} · {fmtBytes(target.free_bytes)} free</div>
              {/if}
              {#if evidenceBytes && target.free_bytes < 2 * evidenceBytes}
                <div class="banner err small">Only {fmtBytes(target.free_bytes)} free on {target.root}. A case needs about 1–2× the size of its evidence ({fmtBytes(evidenceBytes)} of .evtx chosen).</div>
              {/if}
              <div class="small mut">Keep cases in a folder your antivirus does not scan: Hayabusa's output contains attack command lines that Defender can quarantine.</div>
            {/if}
            {#if newDir}
              <div class="small">Case folder: <span class="mono">{newDir}</span></div>
            {:else}
              <div class="small mut">{!newName.trim() ? 'Type a case name.' : 'Choose where to save the case.'} The case folder is named after the case.</div>
            {/if}
          </div>
          <div class="nstep">
            <span class="nlbl">3. Evidence <span class="mut">(optional now; you can add more later)</span></span>
            {#if uploads}<EvidenceUpload onpick={addInputs} bind:busy={uploading} />
              <div class="small mut">Already on the server:</div>{/if}
            <div class="row">
              <PathPicker label="Add evidence folder…" directory onpick={addInputs} help="The folder with the .evtx files; its subfolders are searched too" />
              <PathPicker label="Add .evtx files…" compact directory={false} multiple extensions={['evtx']} onpick={addInputs} help="Add individual .evtx files" />
            </div>
            {#if inputs.length}
              <ul class="mono small">{#each inputs as i, n}<li>{i} <button class="btn small ghost" aria-label="Remove {i}" onclick={() => inputs.splice(n, 1)}>✕</button></li>{/each}</ul>
            {/if}
          </div>
          {#if evidenceAroundCase}
            <div class="banner err small">The case folder would be inside the evidence folder <span class="mono">{evidenceAroundCase}</span>. Hayabusa searches evidence folders with all their subfolders, so it would also read the case's own files. Save the case somewhere else, e.g. next to the evidence folder.</div>
          {/if}
          <div class="row">
            <button class="btn primary" disabled={!newDir || !!evidenceAroundCase || uploading} onclick={createCase}
              title={inputs.length ? 'Create the case, then choose the rules and analyse the evidence' : 'Create the case; add evidence on the next screen'}>
              {inputs.length ? 'Create case and analyse…' : 'Create case'}
            </button>
          </div>
        </div>
        <div class="col">
          <h3>Import Hayabusa results</h3>
          <div class="small mut">Already ran Hayabusa? Load its <b>csv-timeline</b> or <b>json-timeline</b> output (any profile) as a new case. Search, the Hayabusa Timeline and marking work on it; pages that need the raw EVTX (topology, process tree) stay empty.</div>
          <input type="text" placeholder="Case name" bind:value={impName} aria-label="Name of the imported case" />
          <PathPicker label="Choose where to save it…" action="Save here" directory onpick={(p) => (impParent = p[0])} help="The case folder is created inside the folder you choose" />
          {#if impParent}<div class="mono small">{impParent}</div>{/if}
          <PathPicker label="Add results file(s)…" compact directory={false} multiple extensions={['csv', 'json', 'jsonl']} onpick={(p) => { for (const x of p) if (!impFiles.includes(x)) impFiles.push(x); }} help="Hayabusa CSV or JSON / JSONL timeline files" />
          {#if impFiles.length}<ul class="mono small">{#each impFiles as f, n}<li>{f} <button class="btn small ghost" aria-label="Remove {f}" onclick={() => impFiles.splice(n, 1)}>✕</button></li>{/each}</ul>{/if}
          <button class="btn primary" disabled={!impName.trim() || !impParent || !impFiles.length} onclick={importNew} data-testid="import-new">Import as a new case</button>
        </div>
        <div class="col">
          <h3>Open case</h3>
          <PathPicker label="Open case folder…" action="Open" directory onpick={(p) => openCase(p[0])} help="Open an existing .case folder (contains case.json)" />
          {#if st?.recent?.length}
            <div class="mut small">Recent</div>
            {#each st.recent as r}<button class="btn small" style="text-align:left" onclick={() => openCase(r)} title="Open {r}">{r}</button>{/each}
          {/if}
        </div>
      </div>
      {#if st?.hayabusa_error}<div class="banner err" style="margin-top:10px">Hayabusa is not available: {st.hayabusa_error}</div>{/if}
    </div>
  {:else}
    <div class="panel">
      <div class="row">
        <h2 class="grow">{st.case.manifest.name}</h2>
        <span class="mono small mut">{st.case.dir}</span>
        <button class="btn small" onclick={closeCase} disabled={prog?.running || uploading}>Close case</button>
      </div>
      {#if overview?.counts}
        <div class="cards" style="margin-top:10px">
          <div class="card" title="Raw EVTX records indexed"><span class="big">{fmtNum(overview.counts.events)}</span><span class="lbl">events indexed</span></div>
          <div class="card" title="Hayabusa output lines loaded (one alert per line)"><span class="big">{fmtNum(overview.counts.alerts)}</span><span class="lbl">detections (all rule sources)</span></div>
          <div class="card" title="Endpoints identified from the Computer field or folder names"><span class="big">{overview.hosts.length}</span><span class="lbl">hosts</span></div>
          <div class="card" title="Relationships inferred by this tool. Not detections."><span class="big">{fmtNum(overview.counts.links)}</span><span class="lbl">analyst-view links</span></div>
          <div class="card" title="Time span covered by detections"><span class="big small" style="font-size:13px">{fmtTs(overview.counts.first_alert, prefs.tz, false)}<br />{fmtTs(overview.counts.last_alert, prefs.tz, false)}</span><span class="lbl">first / last detection</span></div>
        </div>
      {/if}
    </div>

    <div class="panel">
      <h2>Import Hayabusa results</h2>
      <p class="mut small">Add detections from a Hayabusa <b>csv-timeline</b> or <b>json-timeline</b> file to this case (the file is copied into the case unchanged; each detection points at its exact bytes). Malformed or truncated records are skipped and listed.</p>
      <div class="row">
        <PathPicker label="Add results file(s)…" directory={false} multiple extensions={['csv', 'json', 'jsonl']} onpick={(p) => { for (const x of p) if (!impFiles.includes(x)) impFiles.push(x); }} help="Hayabusa CSV or JSON / JSONL timeline files" />
        <button class="btn primary" disabled={!impFiles.length || prog?.running} onclick={importIntoCase} data-testid="import-into">Import {impFiles.length || ''} file{impFiles.length === 1 ? '' : 's'}</button>
      </div>
      {#if impFiles.length}<ul class="mono small">{#each impFiles as f, n}<li>{f} <button class="btn small ghost" aria-label="Remove {f}" onclick={() => impFiles.splice(n, 1)}>✕</button></li>{/each}</ul>{/if}
      {#if impReport?.length}
        <details open><summary>Last import</summary>
          <table class="grid small"><thead><tr><th>File</th><th>Format</th><th>Detections</th><th>Skipped</th><th>Duplicates</th><th>No time zone</th></tr></thead><tbody>
            {#each impReport as r}<tr><td class="mono">{r.source}</td><td>{r.format}</td><td>{fmtNum(r.rows)}</td><td>{r.skipped}</td><td>{r.duplicates}</td><td>{r.no_zone}</td></tr>
              {#each (r.errors ?? []).slice(0, 8) as er}<tr><td colspan="6" class="mut">line {er.line}: {er.message}{er.kept ? ' (kept)' : ''}</td></tr>{/each}{/each}
          </tbody></table>
        </details>
      {/if}
    </div>

    <div class="panel drop" class:over={dragOver} role="region" aria-label="Add evidence" ondragover={(e) => { e.preventDefault(); dragOver = true; }} ondragleave={() => (dragOver = false)} ondrop={(e) => { e.preventDefault(); dragOver = false; if (uploads) uploader?.drop(e); else toast('Browsers do not give web pages the location of dropped files: use the pickers (or type the path).', 'info'); }}>
      <h2>Add evidence</h2>
      <p class="mut small">Folders are searched recursively for .evtx files. Files are opened read-only and hashed (SHA-256) before analysis.</p>
      {#if uploads}<EvidenceUpload bind:this={uploader} onpick={addInputs} bind:busy={uploading} />
        <div class="small mut" style="margin:8px 0 4px">Already on the server:</div>{/if}
      <div class="row">
        <PathPicker label="Add folder…" directory onpick={addInputs} help="Add a folder; all .evtx files in it and its subfolders are analysed" />
        <PathPicker label="Add .evtx files…" directory={false} multiple extensions={['evtx']} onpick={addInputs} help="Add individual .evtx files" />
        {#if windows}<button class="btn" onclick={live} disabled={prog?.running} title="Export this computer's event logs with wevtutil into the case and analyse the copies. Needs administrator.">Collect live logs from this machine{st.elevated ? '' : ' (admin)'}</button>{/if}
      </div>
      {#if inputs.length}
        <ul class="mono small">{#each inputs as i, n}<li>{i} <button class="btn small ghost" aria-label="Remove {i}" onclick={() => inputs.splice(n, 1)}>✕</button></li>{/each}</ul>
      {/if}
      <details style="margin-top:8px">
        <summary>Detection options (IOC lists, rule level, host naming). Sigma rules and packs are chosen when you press Start analysis.</summary>
        <div class="col" style="margin-top:8px">
          <div class="row">
            <PathPicker label="Add custom Sigma rule folder…" directory onpick={(p) => ruleDirs.push(...p)} help="Your own Sigma rules. Hayabusa runs them with the bundled rules." />
            {#each ruleDirs as r, n}<span class="chip">{r}<button aria-label="remove" onclick={() => ruleDirs.splice(n, 1)}>✕</button></span>{/each}
          </div>
          <div class="row">
            <PathPicker label="Add IOC list…" directory={false} extensions={['txt', 'csv']} onpick={(p) => iocFiles.push(...p)} help="One IOC per line (IP, CIDR, domain, MD5/SHA1/SHA256). Each list is converted to Sigma rules that Hayabusa runs." />
            {#each iocFiles as r, n}<span class="chip">{r}<button aria-label="remove" onclick={() => iocFiles.splice(n, 1)}>✕</button></span>{/each}
          </div>
          <div class="row">
            <label class="inline" title="Hayabusa -m: lowest rule level to load. Informational rules record logons, process starts etc., which the graph and links need.">Minimum rule level
              <select bind:value={minLevel}>{#each ['informational', 'low', 'medium', 'high', 'critical'] as l}<option>{l}</option>{/each}</select></label>
            <label class="inline" title="Hayabusa -n: also run rules marked noisy"><input type="checkbox" bind:checked={noisy} /> include noisy rules</label>
            <label class="inline" title="Where the endpoint name comes from">Host name from
              <select bind:value={hostFrom}><option value="computer">Computer field in each event</option><option value="folder">first folder name under the input</option></select></label>
          </div>
        </div>
      </details>
      {#if st?.hayabusa_error}
        <div class="banner err" style="margin-top:10px" role="alert">Hayabusa is not available: {st.hayabusa_error}. No analysis can start until it is; Search, marking, the Hayabusa Timeline and exports of this case still work.</div>
      {/if}
      <div class="row" style="margin-top:10px">
        <button class="btn primary" disabled={!inputs.length || prog?.running || uploading || !st.hayabusa} onclick={start} title={st.hayabusa ? 'Hash the inputs, run Hayabusa and build the index' : 'Hayabusa is not available (see the message above)'}>Start analysis</button>
      </div>
    </div>

    {#if prog && (prog.running || prog.phase === 'failed' || prog.phase === 'done')}
      <div class="panel" aria-live="polite">
        <div class="row"><h2 class="grow">Analysis {prog.running ? 'running' : prog.phase === 'failed' ? 'failed' : 'complete'}</h2><span class="mut small">{prog.started} {prog.finished ? '→ ' + prog.finished : ''}</span></div>
        <div class="row" style="margin-top:8px">
          <div class="progress big grow" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow={pct} title="Overall progress, weighted by how long each step takes"><div style="width:{pct}%" class:fail={prog.phase === 'failed'}></div><span>{pct}%</span></div>
        </div>
        <div class="row small" style="margin-top:4px">
          <span>Elapsed <b>{fmtEta(prog.elapsed_s)}</b></span>
          {#if prog.running}<span>Remaining <b>{fmtEta(prog.eta_s)}</b></span>{/if}
          <span>Files {prog.files_done}/{prog.files_total}</span>
          <span>{fmtBytes(prog.bytes_done)} / {fmtBytes(prog.bytes_total)} parsed</span>
          <span>Events {fmtNum(prog.events)}</span>
          <span>Detections {fmtNum(prog.alerts)}</span>
        </div>
        {#if prog.steps?.length}
          <div class="steps">
            {#each prog.steps as s (s.id)}
              <div class="step {s.state}">
                <span class="ic" aria-hidden="true">{STATE_ICON[s.state] ?? '○'}</span>
                <span class="nm">{s.label}</span>
                <span class="sbar"><span style="width:{Math.round(s.frac * 100)}%"></span></span>
                <span class="pc mono">{s.state === 'pending' ? '' : Math.round(s.frac * 100) + '%'}</span>
                <span class="dt mut small">{s.detail}{s.state === 'done' && s.secs > 0.5 ? ` · ${fmtEta(s.secs)}` : ''}</span>
              </div>
            {/each}
          </div>
        {/if}
        {#if prog.error}<div class="banner err" style="margin-top:6px">{prog.error}</div>{/if}
        <details style="margin-top:6px"><summary>Log</summary><pre class="json small" style="max-height:220px;overflow:auto">{prog.log.join('\n')}</pre></details>
      </div>
    {/if}

    {#if overview}
      <div class="panel">
        <h2>Hosts and clocks</h2>
        <p class="mut small">Timestamps are stored exactly as recorded (UTC). If a host's clock was wrong, set an offset in seconds; it is applied when pairing events across hosts, and links that depend on uncorrected clocks are marked.</p>
        {#if skew?.flagged?.length}
          <div class="banner" style="margin:6px 0">Likely clock skew: {#each skew.flagged as f}<div>{f.host_a} → {f.host_b}: median Δ {fmtDur(f.median_delta_us)} over {f.samples} paired logons ({f.method})</div>{/each}</div>
        {/if}
        <div class="scroll" style="max-height:360px">
          <table class="grid"><tbody>
            <tr><th>Host</th><th>Files</th><th>Events</th><th>First event</th><th>Last event</th><th title="Where the host name came from">Name from</th><th title="Seconds to add to this host's timestamps">Offset (s)</th></tr>
            {#each overview.hosts as h}
              <tr>
                <td class="mono">{h.host}</td><td>{h.files}</td><td>{fmtNum(h.records)}</td><td class="small">{fmtTs(h.first_ts, prefs.tz, false)}</td><td class="small">{fmtTs(h.last_ts, prefs.tz, false)}</td><td class="small mut">{h.host_source}</td>
                <td><span class="row"><input type="text" style="width:80px" placeholder={offsets[h.host] !== undefined ? String(offsets[h.host] / 1e6) : '0'} bind:value={offsetEdit[h.host]} aria-label="Offset for {h.host} in seconds" /><button class="btn small" onclick={() => setOffset(h.host)} title="Apply (empty removes the offset)">Set</button></span></td>
              </tr>
            {/each}
          </tbody></table>
        </div>
        {#if skew?.estimates?.length}
          <details style="margin-top:6px"><summary>Skew estimates ({skew.estimates.length} host pairs)</summary>
            <table class="grid small"><tbody><tr><th>Source</th><th>Target</th><th>Median Δ</th><th>Samples</th><th>Method</th></tr>
              {#each skew.estimates as e}<tr><td>{e.host_a}</td><td>{e.host_b}</td><td>{fmtDur(e.median_delta_us)}</td><td>{e.samples}</td><td>{e.method}</td></tr>{/each}
            </tbody></table><p class="mut small">{skew.note}</p></details>
        {/if}
        {#if skew?.time_change_total}
          <details bind:open={showChanges}><summary>Recorded system time changes ({fmtNum(skew.time_change_total)})</summary>
            {#if showChanges}
              <table class="grid small"><tbody><tr><th>Host</th><th>Changes</th><th>First</th><th>Last</th></tr>
                {#each skew.time_change_summary as h}<tr><td>{h.host}</td><td>{fmtNum(h.n)}</td><td>{fmtTs(h.first_ts, prefs.tz, false)}</td><td>{fmtTs(h.last_ts, prefs.tz, false)}</td></tr>{/each}
              </tbody></table>
              <div class="mut small" style="margin-top:4px">Most recent {skew.time_changes.length}{skew.time_change_total > skew.time_changes.length ? ` of ${fmtNum(skew.time_change_total)}` : ''} (search <span class="mono">EventID:4616</span> for all):</div>
              <div class="scroll" style="max-height:260px"><table class="grid small"><tbody>{#each skew.time_changes as t}<tr><td>{t.host}</td><td>{fmtTs(t.ts, prefs.tz)}</td><td class="mono">{t.old_time} → {t.new_time}</td><td>{t.source}</td></tr>{/each}</tbody></table></div>
            {/if}
          </details>
        {/if}
      </div>

      <div class="panel">
        <h2>Provenance</h2>
        <div class="kv small" style="margin-top:6px">
          <div>Hayabusa</div><div>{overview.manifest.hayabusa.version} · exe SHA-256 <span class="mono">{overview.manifest.hayabusa.exe_sha256}</span></div>
          <div>Release zip SHA-256</div><div class="mono">{overview.manifest.hayabusa.release_zip_sha256}</div>
          <div>Rules</div><div>hayabusa-rules commit <span class="mono">{overview.manifest.hayabusa.rules_commit}</span> · {overview.manifest.hayabusa.rule_files} files · rule-set hash <span class="mono">{overview.manifest.hayabusa.rules_hash?.slice(0, 24)}…</span></div>
          <div>Options</div><div class="mono">{JSON.stringify(overview.manifest.hayabusa.options)}</div>
          <div>Rule configuration changes</div><div>{overview.modified_rules.length} correlation rule file(s) given <span class="mono">generate: true</span> so contributing detections are emitted by Hayabusa</div>
        </div>
        <details style="margin-top:6px"><summary>Hayabusa runs ({overview.runs.length})</summary>
          <table class="grid small"><tbody><tr><th>#</th><th>Exit</th><th>Rows</th><th>Rule parse errors</th><th>Arguments</th></tr>
            {#each overview.runs as r}<tr><td>{r.id}</td><td>{r.exit_code}</td><td>{fmtNum(r.rows)}</td><td class:bad={r.rule_parse_errors > 0}>{r.rule_parse_errors}</td><td class="mono small wrap">{(() => { const a = jsonOr<unknown>(r.args, null); return Array.isArray(a) ? a.join(' ') : String(r.args ?? ''); })()}</td></tr>{/each}
          </tbody></table></details>
        <details><summary>Input files ({overview.files.length}) with SHA-256</summary>
          <div class="scroll" style="max-height:300px"><table class="grid small"><tbody><tr><th>File</th><th>Host</th><th>Records</th><th>Parse errors</th><th>SHA-256</th></tr>
            {#each overview.files as f}<tr><td class="mono small">{f.path}</td><td>{f.host}</td><td>{f.records}</td><td>{f.parse_errors}</td><td class="mono small">{f.sha256}</td></tr>{/each}
          </tbody></table></div></details>
      </div>

      <div class="panel">
        <h2>Case notes</h2>
        <textarea rows="4" bind:value={notes} aria-label="Case notes"></textarea>
        <div class="row" style="margin-top:6px"><button class="btn small" onclick={saveNotes}>Save notes</button></div>
      </div>
    {/if}
  {/if}
</div>

{#if askRules}
  <RulesPrompt initialDirs={ruleDirs} oncancel={() => (askRules = false)} onstart={run} />
{/if}

<style>
  .newcase { gap: 10px; }
  .nstep { display: grid; gap: 4px; }
  .nlbl { font-weight: 600; font-size: 12px; color: var(--fg2); }
  .newcase .row.nowrap { flex-wrap: nowrap; }
  .newcase ul { margin: 2px 0 0; padding-left: 18px; }
  .newcase .chip.drive { cursor: pointer; margin: 2px 4px 0 0; color: var(--fg); }
  .newcase .chip.drive:hover { border-color: var(--accent); }
  .ok-text { color: var(--ok-fg); }
  .progress.big { height: 22px; position: relative; }
  .progress.big > span { position: absolute; inset: 0; display: grid; place-items: center; font-weight: 700; font-size: 12px; }
  .progress .fail { background: #c43c5c !important; }
  .steps { display: grid; gap: 3px; margin-top: 10px; }
  .step { display: grid; grid-template-columns: 18px 210px 160px 44px 1fr; gap: 8px; align-items: center; font-size: 12px; }
  .step.pending { opacity: .55; }
  .step.done .ic { color: var(--ok-fg); }
  .step.running .ic { color: var(--accent); }
  .step.failed .ic { color: var(--bad); }
  .sbar { height: 6px; background: var(--panel2); border-radius: 3px; overflow: hidden; }
  .sbar > span { display: block; height: 100%; background: var(--accent); border-radius: 3px; transition: width .4s; }
  .step.done .sbar > span { background: var(--ok-fg); }
  .dt { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-top: 10px; }
  .drop.over { outline: 2px dashed var(--accent); }
  .bad { color: var(--bad); font-weight: 700; }
  ul { margin: 6px 0; padding-left: 18px; }
</style>
