<script lang="ts">
  // Threat intel: every IP address of the case, and for the public ones the answers of VirusTotal and/or
  // AbuseIPDB (with the analyst's own API keys). Nothing is sent until the analyst starts a lookup; only
  // public addresses are sent. Countries on the high-risk list mark an address malicious. When the case has
  // lookups, the first-seen rules BA-015 / BA-016 run (Alerts, Anomaly dashboard).
  import { call } from '../lib/api';
  import { app, toast, go, valueMenu, useTab, refreshStatus, prefs } from '../lib/state.svelte';
  import { fmtTs, fmtNum, clip } from '../lib/format';

  const tabRef = useTab();
  let settings: any = $state(null);
  let data: any = $state(null);
  let loading = $state(false);
  let vtKey = $state('');
  let abKey = $state('');
  let showSettings = $state(false);
  let useVt = $state(true);
  let useAb = $state(true);
  let rescan = $state(false);
  let verdictF = $state<string>(tabRef?.params.verdict ?? 'public');
  let q = $state('');
  let newCountry = $state('');
  let busy = $state('');

  const regionName = (() => {
    try {
      const d = new Intl.DisplayNames(['en'], { type: 'region' });
      return (cc: string) => { try { return d.of(cc) ?? cc; } catch { return cc; } };
    } catch {
      return (cc: string) => cc;
    }
  })();

  async function loadSettings() {
    try {
      settings = await call('intel.settings_get');
      if (!settings.has_vt && !settings.has_abuse) showSettings = true;
      useVt = settings.has_vt;
      useAb = settings.has_abuse;
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function loadList() {
    loading = true;
    try {
      data = await call('intel.list');
    } catch (e) {
      toast(String(e), 'error');
    }
    loading = false;
  }
  $effect(() => {
    void app.dataVersion;
    loadSettings();
    loadList();
  });
  // while a lookup runs: refresh the table every few seconds; once more when it ends
  const running = $derived(!!app.status?.intel?.running);
  let wasRunning = false;
  $effect(() => {
    const r = running;
    if (r) {
      wasRunning = true;
      const t = setInterval(loadList, 3000);
      return () => clearInterval(t);
    } else if (wasRunning) {
      wasRunning = false;
      loadList();
    }
  });

  async function save(extra: Record<string, unknown> = {}) {
    busy = 'save';
    // only what is in the boxes now is sent, and only that is cleared afterwards (a key typed into the
    // other box meanwhile stays)
    const sent = { vt: vtKey, ab: abKey };
    try {
      settings = await call('intel.settings_set', { vt_key: sent.vt, abuse_key: sent.ab, ...extra });
      if (sent.vt) useVt = true;
      if (sent.ab) useAb = true;
      if (vtKey === sent.vt) vtKey = '';
      if (abKey === sent.ab) abKey = '';
      toast('Saved', 'ok');
      await loadList();
    } catch (e) {
      toast(String(e), 'error');
    }
    busy = '';
  }
  async function test(provider: string, key: string) {
    busy = 'test-' + provider;
    try {
      const r: any = await call('intel.test', { provider, key });
      toast(r.message, r.ok ? 'ok' : 'error');
    } catch (e) {
      toast(String(e), 'error');
    }
    busy = '';
  }
  async function start() {
    const providers = [useVt && settings?.has_vt ? 'virustotal' : '', useAb && settings?.has_abuse ? 'abuseipdb' : ''].filter(Boolean);
    if (!providers.length) {
      showSettings = true;
      return toast('Enter a VirusTotal or AbuseIPDB API key first', 'error');
    }
    try {
      await call('intel.start', { providers, rescan });
      await refreshStatus();
      await loadList();
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function stop() {
    await call('intel.stop');
    toast('Stopping after the current request…');
  }
  async function rerunRules() {
    busy = 'rules';
    try {
      const r: any = await call('intel.rules_rerun');
      toast(`First-seen rules: ${Object.entries(r.counts ?? {}).map(([k, v]) => `${k} ${v}`).join(', ') || 'no findings'}${r.note ? ` (${r.note})` : ''}`, 'ok');
      app.dataVersion++;
    } catch (e) {
      toast(String(e), 'error');
    }
    busy = '';
  }
  function addCountry() {
    const c = newCountry.trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(c)) return toast('A country is its two-letter code, e.g. RU', 'error');
    newCountry = '';
    save({ risky_countries: [...new Set([...(settings?.risky_countries ?? []), c])] });
  }
  function removeCountry(c: string) {
    save({ risky_countries: (settings?.risky_countries ?? []).filter((x: string) => x !== c) });
  }

  const progress = $derived(data?.progress ?? null);
  const counts = $derived(data?.by_verdict ?? {});
  const publicN = $derived(((data?.rows ?? []) as any[]).filter((r) => r.public).length);
  const VORDER: Record<string, number> = { malicious: 0, suspicious: 1, unknown: 2, clean: 3, private: 4 };
  const verdictOf = (r: any) => (!r.public ? 'private' : r.ti?.verdict ?? 'unknown');
  const rows = $derived.by(() => {
    let v = ((data?.rows ?? []) as any[]).slice();
    if (verdictF === 'public') v = v.filter((r) => r.public);
    else if (verdictF !== 'all') v = v.filter((r) => verdictOf(r) === verdictF);
    const s = q.trim().toLowerCase();
    if (s) v = v.filter((r) => [r.ip, r.ti?.country, r.ti?.country ? regionName(r.ti.country) : '', r.ti?.vt_owner, r.ti?.abuse_isp, r.host_list].some((x) => String(x ?? '').toLowerCase().includes(s)));
    v.sort((a, b) => VORDER[verdictOf(a)] - VORDER[verdictOf(b)] || b.ok_in - a.ok_in || b.in - a.in || b.hosts - a.hosts);
    return v.slice(0, 2000);
  });
  const eta = $derived.by(() => {
    if (!progress?.running || !settings) return '';
    let m = 0;
    for (const p of progress.per ?? []) {
      const left = (p.total ?? 0) - (p.done ?? 0);
      const rpm = p.provider === 'VirusTotal' ? settings.vt_rpm : settings.abuse_rpm;
      m = Math.max(m, left / Math.max(1, rpm));
    }
    return m < 1 ? 'under a minute' : m < 90 ? `about ${Math.ceil(m)} min` : `about ${(m / 60).toFixed(1)} h`;
  });
  const fsRules = $derived(((data?.first_seen ?? []) as any[]));
</script>

<div class="intel">
  <div class="row">
    <h2>Threat intel</h2>
    <span class="mut small">{fmtNum(data?.rows?.length ?? 0)} IP addresses in the case, {fmtNum(publicN)} public</span>
    <div class="spacer"></div>
    <button class="btn small" onclick={() => (showSettings = !showSettings)} aria-expanded={showSettings}>{showSettings ? 'Hide settings' : 'API keys & settings'}</button>
  </div>

  {#if showSettings && settings}
    <div class="panel settings">
      <div class="banner small">
        <b>Optional and off by default.</b> When you start a lookup, the <b>public</b> IP addresses of this case (never private, loopback or link-local ones) are sent, one per request over HTTPS, to the services you choose. Nothing else from the case is sent. The keys are stored {settings.storage}, never inside a case or an export.
      </div>
      <div class="keys">
        <div class="key">
          <h3>VirusTotal <a class="small" href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noreferrer">get a key</a></h3>
          <div class="row">
            <input type="password" class="mono grow" bind:value={vtKey} placeholder={settings.has_vt ? `saved (${settings.vt_hint ?? '…'}) - type to replace` : 'VirusTotal API key'} aria-label="VirusTotal API key" autocomplete="off" />
            <button class="btn small" disabled={!vtKey && !settings.has_vt || busy !== ''} onclick={() => test('virustotal', vtKey)}>{busy === 'test-virustotal' ? 'Testing…' : 'Test'}</button>
            <button class="btn small primary" disabled={!vtKey || busy !== ''} onclick={() => save()}>Save</button>
            {#if settings.has_vt}<button class="btn small ghost" onclick={() => save({ clear_vt: true })}>Remove</button>{/if}
          </div>
          <label class="inline small">Requests per minute <input type="number" min="1" max="1000" value={settings.vt_rpm} style="width:70px" onchange={(e) => save({ vt_rpm: Number((e.target as HTMLInputElement).value) })} /> <span class="mut">public API: 4 per minute, 500 per day</span></label>
        </div>
        <div class="key">
          <h3>AbuseIPDB <a class="small" href="https://www.abuseipdb.com/account/api" target="_blank" rel="noreferrer">get a key</a></h3>
          <div class="row">
            <input type="password" class="mono grow" bind:value={abKey} placeholder={settings.has_abuse ? `saved (${settings.abuse_hint ?? '…'}) - type to replace` : 'AbuseIPDB API key'} aria-label="AbuseIPDB API key" autocomplete="off" />
            <button class="btn small" disabled={!abKey && !settings.has_abuse || busy !== ''} onclick={() => test('abuseipdb', abKey)}>{busy === 'test-abuseipdb' ? 'Testing…' : 'Test'}</button>
            <button class="btn small primary" disabled={!abKey || busy !== ''} onclick={() => save()}>Save</button>
            {#if settings.has_abuse}<button class="btn small ghost" onclick={() => save({ clear_abuse: true })}>Remove</button>{/if}
          </div>
          <label class="inline small">Requests per minute <input type="number" min="1" max="1000" value={settings.abuse_rpm} style="width:70px" onchange={(e) => save({ abuse_rpm: Number((e.target as HTMLInputElement).value) })} /> <span class="mut">free plan: 1,000 checks per day</span></label>
        </div>
      </div>
      <div class="key">
        <h3>High-risk countries</h3>
        <p class="mut small">An address located in one of these countries (country from VirusTotal, else AbuseIPDB) is marked <b>malicious</b>, whatever the services say.</p>
        <div class="row">
          {#each settings.risky_countries as c}<span class="chip cc" title={regionName(c)}><b>{c}</b> {regionName(c)}<button aria-label="Remove {c}" onclick={() => removeCountry(c)}>✕</button></span>{/each}
          <input type="text" bind:value={newCountry} maxlength="2" placeholder="add, e.g. KP" style="width:110px" onkeydown={(e) => e.key === 'Enter' && addCountry()} aria-label="Country code to add" />
          <button class="btn small" onclick={addCountry}>Add</button>
          <button class="btn small ghost" onclick={() => save({ risky_countries: ['NL', 'RU', 'UA', 'CN', 'SG', 'TH', 'VN', 'IR'] })}>Default list</button>
        </div>
      </div>
      <div class="key">
        <h3>First-seen rules (BA-015 per device, BA-016 whole case)</h3>
        <p class="mut small">After a lookup: an alert when an internet address or a <b>country</b> connects to a device (or to the case) for the first time within the window, e.g. 1 day = nothing from it in the 24 hours before. A device needs that many days of logs before the connection, otherwise there is nothing to compare with. High when the country is on the list above or the address is malicious.</p>
        <div class="row">
          <label class="inline"><input type="checkbox" checked={settings.first_seen_enabled} onchange={(e) => save({ first_seen_enabled: (e.target as HTMLInputElement).checked })} /> enabled</label>
          <label class="inline">Window <input type="number" min="1" max="365" value={settings.first_seen_days} style="width:70px" onchange={(e) => save({ first_seen_days: Number((e.target as HTMLInputElement).value) })} /> day(s)</label>
          <button class="btn small" disabled={busy !== '' || running} onclick={rerunRules} title="Run the two rules again with these settings (no request is sent)">{busy === 'rules' ? 'Running…' : 'Re-run the rules now'}</button>
        </div>
      </div>
    </div>
  {/if}

  <div class="panel act">
    <div class="row">
      {#if running}
        <b>Checking addresses…</b>
        <span class="mut small">{progress?.done ?? 0} of {progress?.total ?? 0} lookups{eta ? ` · ${eta} left` : ''}</span>
        <div class="spacer"></div>
        <button class="btn danger" onclick={stop}>Stop</button>
      {:else}
        <span>Check the <b>{fmtNum(publicN)}</b> public addresses with</span>
        <label class="inline" class:mut={!settings?.has_vt}><input type="checkbox" bind:checked={useVt} disabled={!settings?.has_vt} /> VirusTotal{settings && !settings.has_vt ? ' (no key)' : ''}</label>
        <label class="inline" class:mut={!settings?.has_abuse}><input type="checkbox" bind:checked={useAb} disabled={!settings?.has_abuse} /> AbuseIPDB{settings && !settings.has_abuse ? ' (no key)' : ''}</label>
        <label class="inline small" title="Also addresses already checked"><input type="checkbox" bind:checked={rescan} /> check again</label>
        <div class="spacer"></div>
        <button class="btn primary" disabled={!publicN} onclick={start}>{progress?.finished && !rescan ? 'Continue / check new' : 'Start lookup'}</button>
      {/if}
    </div>
    {#if progress?.per?.length}
      <div class="provs">
        {#each progress.per as p}
          <div class="prov small">
            <span class="pn">{p.provider}</span>
            <div class="progress grow"><div style="width:{p.total ? (100 * p.done) / p.total : 100}%"></div></div>
            <span class="mut">{p.done}/{p.total} · {p.state}{p.errors ? ` · ${p.errors} error(s)` : ''}</span>
            {#if p.message}<span class="mut msg" title={p.message}>{clip(p.message, 90)}</span>{/if}
          </div>
        {/each}
        {#if progress.finished}<div class="mut small">{progress.message} · {progress.finished.replace('T', ' ').slice(0, 19)} UTC</div>{/if}
      </div>
    {/if}
  </div>

  <div class="cards">
    {#each [['malicious', 'malicious', 'var(--sev-5)'], ['suspicious', 'suspicious', 'var(--sev-3)'], ['clean', 'clean', 'var(--good-line)'], ['unknown', 'not checked', 'var(--line2)'], ['private', 'private (never sent)', 'var(--line2)']] as [k, label, col]}
      <button class="card vcard" class:act={verdictF === k} style="--c:{col}" onclick={() => (verdictF = verdictF === k ? 'public' : k)}>
        <span class="big">{fmtNum(counts[k] ?? 0)}</span><span class="lbl">{label}</span>
      </button>
    {/each}
    <div class="card fs">
      <span class="lbl">First-seen alerts</span>
      {#if fsRules.length}
        {#each fsRules as r}<div class="small"><b>{r.rule_id}</b> {fmtNum(r.n)} finding(s)</div>{/each}
        <button class="btn small" onclick={() => go('alerts')}>Open Alerts</button>
      {:else}<span class="mut small">{data?.case_rules ? 'none' : 'after the first lookup'}</span>{/if}
    </div>
  </div>

  <div class="row small">
    <label class="inline">Show <select bind:value={verdictF}><option value="public">public addresses</option><option value="all">all addresses</option><option value="malicious">malicious</option><option value="suspicious">suspicious</option><option value="clean">clean</option><option value="unknown">not checked</option><option value="private">private</option></select></label>
    <input type="search" bind:value={q} placeholder="Filter: address, country, owner, host" style="width:260px" aria-label="Filter addresses" />
    <span class="mut">{fmtNum(rows.length)} shown · click an address for Indicator search · right-click for more</span>
  </div>

  <div class="tablewrap" class:stale={loading}>
    <table class="grid small fixed">
      <colgroup><col style="width:150px" /><col style="width:100px" /><col style="width:150px" /><col style="width:90px" /><col style="width:90px" /><col /><col style="width:62px" /><col style="width:62px" /><col style="width:70px" /><col style="width:130px" /><col style="width:150px" /></colgroup>
      <thead><tr><th>Address</th><th>Verdict</th><th>Country</th><th title="VirusTotal engines: malicious / suspicious">VirusTotal</th><th title="AbuseIPDB abuse confidence">AbuseIPDB</th><th>Owner / ISP · why</th><th class="num" title="Connections and logons from it to case hosts">In</th><th class="num" title="Connections from case hosts to it">Out</th><th class="num" title="Successful logons from it">Logons</th><th>Hosts</th><th>Last seen</th></tr></thead>
      <tbody>
        {#each rows as r (r.ip)}
          {@const v = verdictOf(r)}
          <tr class="click" onclick={(e) => go('pivot', { q: r.ip, kind: 'ip' }, { newTab: e.ctrlKey, title: `Indicator: ${r.ip}` })} oncontextmenu={(e) => valueMenu(e, 'ip', r.ip)}>
            <td class="mono cut" title={r.ip}>{r.ip}</td>
            <td><span class="verdict v-{v}">{v === 'unknown' ? 'not checked' : v}</span></td>
            <td class="cut" title={r.ti?.country ? regionName(r.ti.country) : ''}>{#if r.ti?.country}<b class:risky={r.ti.risky_country}>{r.ti.country}</b> {regionName(r.ti.country)}{:else}<span class="mut">—</span>{/if}</td>
            <td>{#if r.ti?.vt_checked}{#if r.ti.vt_error}<span class="mut" title={r.ti.vt_error}>{clip(r.ti.vt_error, 14)}</span>{:else}<span class:bad={r.ti.vt_malicious > 0}>{r.ti.vt_malicious ?? 0}</span> / {r.ti.vt_suspicious ?? 0}{/if}{:else}<span class="mut">—</span>{/if}</td>
            <td>{#if r.ti?.abuse_checked}{#if r.ti.abuse_error}<span class="mut" title={r.ti.abuse_error}>{clip(r.ti.abuse_error, 14)}</span>{:else}<span class:bad={r.ti.abuse_score >= 25}>{r.ti.abuse_score ?? 0}%</span>{r.ti.abuse_tor ? ' · Tor' : ''}{/if}{:else}<span class="mut">—</span>{/if}</td>
            <td class="cut" title="{r.ti?.vt_owner ?? r.ti?.abuse_isp ?? ''}{r.ti?.reason ? '\n' + r.ti.reason : ''}">{r.ti?.vt_owner ?? r.ti?.abuse_isp ?? ''}{#if r.ti?.reason}<span class="mut"> · {r.ti.reason}</span>{/if}</td>
            <td class="num">{fmtNum(r.in)}</td>
            <td class="num">{fmtNum(r.out)}</td>
            <td class="num">{r.ok_in ? fmtNum(r.ok_in) : ''}</td>
            <td class="mono cut" title={String(r.host_list ?? '').replace(/,/g, ', ')}>{String(r.host_list ?? '').replace(/,/g, ', ')}</td>
            <td class="cut">{r.last_ts ? fmtTs(r.last_ts, prefs.tz, false) : ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if !rows.length && !loading}<div class="empty">{data?.rows?.length ? 'No address matches.' : 'No IP addresses in this case.'}</div>{/if}
  </div>
</div>

<style>
  .intel { display: flex; flex-direction: column; gap: 8px; height: 100%; min-height: 0; }
  .intel > * { flex: none; }
  .settings { display: grid; gap: 10px; max-height: 52vh; overflow: auto; }
  .keys { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .key { display: grid; gap: 6px; align-content: start; }
  .key h3 { display: flex; gap: 8px; align-items: baseline; }
  .key p { margin: 0; }
  .cc button { margin-left: 2px; }
  .act .row { gap: 10px; }
  .provs { display: grid; gap: 4px; margin-top: 8px; }
  .prov { display: grid; grid-template-columns: 90px minmax(120px, 1fr) auto minmax(0, 1.2fr); gap: 10px; align-items: center; }
  .pn { font-weight: 600; }
  .msg { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cards { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
  .vcard { text-align: left; cursor: pointer; border-left: 4px solid var(--c); font: inherit; color: inherit; }
  .vcard.act { outline: 2px solid var(--accent); }
  .fs { display: grid; gap: 2px; align-content: start; }
  .tablewrap { flex: 1 1 auto; min-height: 160px; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); }
  .tablewrap.stale { opacity: .7; }
  table.fixed { table-layout: fixed; width: 100%; }
  .cut { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .num { text-align: right; }
  .verdict { display: inline-block; padding: 0 7px; border-radius: 9px; font-size: 11px; font-weight: 600; line-height: 18px; border: 1px solid var(--line2); }
  .v-malicious { background: var(--sev-5); color: var(--sev-5-fg); border-color: var(--sev-5); }
  .v-suspicious { background: var(--sev-3); color: var(--sev-3-fg); border-color: var(--sev-3); }
  .v-clean { color: var(--good); border-color: var(--good-line); }
  .v-unknown, .v-private { color: var(--mut); }
  .risky { color: var(--bad); }
  .bad { color: var(--bad); font-weight: 700; }
</style>
