<script lang="ts">
  // Asked before every analysis: which rules run against the EVTX files besides Hayabusa's own.
  import { onMount } from 'svelte';
  import { call } from '../lib/api';
  import { fmtNum } from '../lib/format';
  import { app, toast } from '../lib/state.svelte';
  import PathPicker from './PathPicker.svelte';

  interface Props {
    initialDirs: string[];
    oncancel: () => void;
    onstart: (cfg: { custom_rule_dirs: string[]; rule_packs: string[]; skip_anomaly: boolean; intel_providers: string[] }) => void;
  }
  let { initialDirs, oncancel, onstart }: Props = $props();

  let info: any = $state(null);
  let hasOwn = $state<'yes' | 'no' | ''>('');
  let dirs: string[] = $state([]);
  let packs: string[] = $state([]);
  let anomaly = $state(true);
  let previews: Record<string, any> = $state({});
  let checking = $state('');
  // optional threat intelligence right after the analysis (the analyst's own API keys)
  let ti: any = $state(null);
  let tiOn = $state(false);
  let tiVt = $state(true);
  let tiAb = $state(true);
  let vtKey = $state('');
  let abKey = $state('');
  let tiBusy = $state(false);

  onMount(async () => {
    call('intel.settings_get').then((v) => { ti = v; tiVt = v.has_vt || !v.has_abuse; tiAb = v.has_abuse; }).catch(() => {});
    try {
      info = await call('rules.sources');
      dirs = [...initialDirs];
      if (info.custom_default_files > 0 && !dirs.includes(info.custom_default)) dirs.unshift(info.custom_default);
      for (const r of info.recent ?? []) if (r.files > 0 && !dirs.includes(r.path) && initialDirs.length === 0) { /* offered, not preselected */ }
      hasOwn = dirs.length ? 'yes' : '';
      packs = (info.packs ?? []).map((p: any) => p.path);
      for (const d of dirs) preview(d);
    } catch (e) {
      toast(String(e), 'error');
    }
  });

  async function preview(d: string) {
    checking = d;
    try {
      previews[d] = await call('rules.preview_dir', { dir: d });
    } catch (e) {
      previews[d] = { error: String(e) };
    }
    checking = '';
  }
  function addDir(d: string) {
    if (!dirs.includes(d)) dirs.push(d);
    hasOwn = 'yes';
    preview(d);
  }
  function removeDir(d: string) {
    dirs = dirs.filter((x) => x !== d);
  }
  async function go() {
    const use = hasOwn === 'yes' ? dirs : [];
    if (use.length) await call('rules.remember_dirs', { dirs: use }).catch(() => {});
    let providers: string[] = [];
    if (tiOn) {
      tiBusy = true;
      try {
        // keys typed here are saved (encrypted) like on the Threat intel page
        if (vtKey.trim() || abKey.trim()) ti = await call('intel.settings_set', { vt_key: vtKey, abuse_key: abKey });
      } catch (e) {
        tiBusy = false;
        return toast(String(e), 'error');
      }
      tiBusy = false;
      providers = [tiVt && ti?.has_vt ? 'virustotal' : '', tiAb && ti?.has_abuse ? 'abuseipdb' : ''].filter(Boolean);
      if (!providers.length) return toast('Threat intel: enter a VirusTotal or AbuseIPDB API key, or untick it', 'error');
    }
    onstart({ custom_rule_dirs: use, rule_packs: packs, skip_anomaly: !anomaly, intel_providers: providers });
  }
  const builtinRules = $derived(app.status?.hayabusa ? 'pinned hayabusa-rules ' + String(app.status.hayabusa.rules_commit ?? '').slice(0, 8) : '');
  const ownTotal = $derived(dirs.reduce((a, d) => a + (previews[d]?.files ?? 0), 0));
</script>

<div class="modal-bg" role="presentation">
  <div class="modal rules" role="dialog" aria-modal="true" aria-label="Rules for this analysis">
    <h2>Before the analysis: which rules should run?</h2>
    <p class="mut small">Hayabusa is the detection engine. Every rule below is executed by Hayabusa against the EVTX files. Sigma is the rule format for event logs; YARA rules match bytes in files and memory and do not apply to EVTX records.</p>

    <section>
      <div class="row"><span class="tick on">✓</span><b class="grow">Built-in Hayabusa rules</b><span class="mut small">{builtinRules}</span></div>
      <p class="mut small ind">About 5,000 rules (Hayabusa's own plus the complete SigmaHQ Windows set, already converted). Results appear on the <b>Hayabusa timeline</b>.</p>
    </section>

    <section>
      <b>Do you have your own Sigma rules?</b>
      <div class="row ind" style="margin-top:4px">
        <label class="inline"><input type="radio" bind:group={hasOwn} value="yes" /> Yes, run my rules</label>
        <label class="inline"><input type="radio" bind:group={hasOwn} value="no" /> No</label>
      </div>
      {#if info}
        <div class="hint ind small">
          Put <span class="mono">.yml</span> / <span class="mono">.yaml</span> Sigma files in
          <span class="mono path" title="Default folder for your own rules">{info.custom_default}</span>
          and they are picked up automatically ({fmtNum(info.custom_default_files)} file{info.custom_default_files === 1 ? '' : 's'} there now), or add any other folder.
          Generic Sigma rules (<span class="mono">logsource: category: process_creation</span>, <span class="mono">service: security</span> …) are converted for Sysmon and for built-in Windows logs automatically.
        </div>
      {/if}
      {#if hasOwn === 'yes'}
        <div class="col ind" style="margin-top:6px">
          {#each dirs as d (d)}
            <div class="dirrow">
              <span class="mono small grow" title={d}>{d}</span>
              {#if checking === d}<span class="mut small">checking…</span>
              {:else if previews[d]?.error}<span class="bad small">{previews[d].error}</span>
              {:else if previews[d]}
                <span class="small">{fmtNum(previews[d].files)} rule file(s): {previews[d].converted} converted, {previews[d].passed_through} ready{#if previews[d].failed?.length}, <span class="bad" title={previews[d].failed.map((f: any) => f[0] + ': ' + f[1]).join('\n')}>{previews[d].failed.length} not usable</span>{/if}</span>
              {/if}
              <button class="btn small ghost" aria-label="Remove {d}" onclick={() => removeDir(d)}>✕</button>
            </div>
          {/each}
          <div class="row">
            <PathPicker label="Add rule folder…" directory onpick={(p) => p.forEach(addDir)} help="A folder with your Sigma rules (searched recursively)" />
            {#if info && !dirs.includes(info.custom_default)}<button class="btn small" onclick={() => addDir(info.custom_default)}>Use default folder</button>{/if}
            {#each (info?.recent ?? []).filter((r: any) => !dirs.includes(r.path)) as r}
              <button class="btn small" title="Used before: {r.path}" onclick={() => addDir(r.path)}>+ {r.path.split(/[\\/]/).pop()} ({r.files})</button>
            {/each}
          </div>
          {#if dirs.length === 0}<div class="mut small">No folder chosen yet.</div>{/if}
        </div>
      {/if}
    </section>

    <section>
      <b>Community Sigma packs</b> <span class="mut small">(bundled under {info?.rules_root ?? 'rules'}{app.status?.platform?.sep ?? '\\'}packs; rules that duplicate a built-in rule are skipped)</span>
      {#each info?.packs ?? [] as pk (pk.path)}
        <label class="pack">
          <input type="checkbox" value={pk.path} bind:group={packs} />
          <span class="grow"><b>{pk.name}</b> · {pk.files} rules · <span class="mut">{pk.license}</span><br /><span class="mut small">{pk.description} — {pk.source} @ {String(pk.commit ?? '').slice(0, 8)} ({pk.commit_date})</span></span>
        </label>
      {:else}
        <div class="mut small ind">No packs found.</div>
      {/each}
      <p class="mut small ind">Hits from your rules and from packs appear on the <b>Alerts</b> page and the <b>Custom Sigma timeline</b>.</p>
    </section>

    <section>
      <label class="inline"><input type="checkbox" bind:checked={anomaly} /> <b>Built-in baseline rules</b></label>
      <p class="mut small ind">Compare every host with its own history: connection and failed-logon spikes, first-time SMB/RDP contact between hosts, successful logon after password guessing, new accounts, rare processes, new services. Shown as “baseline anomaly”, separate from Hayabusa detections.</p>
    </section>

    <section>
      <label class="inline"><input type="checkbox" bind:checked={tiOn} /> <b>Threat intelligence for IP addresses</b> <span class="mut small">(optional, online)</span></label>
      <p class="mut small ind">After the analysis, check every <b>public</b> IP address of the case with VirusTotal and/or AbuseIPDB, using your own API key. Addresses in high-risk countries (NL, RU, UA, CN, SG, TH, VN, IR by default; editable on the Threat intel page) are marked malicious, and the first-seen rules raise an alert when an address or a country connects to a device for the first time in 1 day. Only public addresses are sent; keys are stored encrypted for your Windows account.</p>
      {#if tiOn}
        <div class="col ind tikeys">
          <div class="row">
            <label class="inline"><input type="checkbox" bind:checked={tiVt} /> VirusTotal</label>
            {#if ti?.has_vt}<span class="mut small">key saved ({ti.vt_hint})</span>{:else}<input type="password" class="mono grow" bind:value={vtKey} placeholder="VirusTotal API key" aria-label="VirusTotal API key" autocomplete="off" />{/if}
          </div>
          <div class="row">
            <label class="inline"><input type="checkbox" bind:checked={tiAb} /> AbuseIPDB</label>
            {#if ti?.has_abuse}<span class="mut small">key saved ({ti.abuse_hint})</span>{:else}<input type="password" class="mono grow" bind:value={abKey} placeholder="AbuseIPDB API key" aria-label="AbuseIPDB API key" autocomplete="off" />{/if}
          </div>
          <span class="mut small">VirusTotal's public API allows 4 lookups a minute (500 a day): a case with many public addresses takes a while; the analysis itself does not wait for it. Progress and results are on the <b>Threat intel</b> page.</span>
        </div>
      {/if}
    </section>

    <div class="row" style="margin-top:12px">
      <span class="mut small">{hasOwn === 'yes' ? `${dirs.length} folder(s), ${fmtNum(ownTotal)} file(s)` : 'Own rules: none'} · {packs.length} pack(s)</span>
      <div class="spacer"></div>
      <button class="btn" onclick={oncancel}>Cancel</button>
      <button class="btn primary" disabled={hasOwn === '' || (hasOwn === 'yes' && dirs.length === 0)} onclick={go} title={hasOwn === '' ? 'Answer whether you have your own Sigma rules' : 'Start the analysis'}>{tiBusy ? 'Saving keys…' : 'Start analysis'}</button>
    </div>
  </div>
</div>

<style>
  .rules { width: min(780px, 94vw); }
  section { border-top: 1px solid var(--line); padding: 10px 0; }
  .ind { margin-left: 22px; }
  .tick { display: inline-block; width: 16px; color: var(--ok-fg); font-weight: 700; }
  .hint { background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 8px; margin-top: 6px; }
  .path { background: var(--bg2); padding: 0 4px; border-radius: 3px; user-select: all; }
  .dirrow { display: flex; gap: 8px; align-items: center; background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 4px 8px; }
  .pack { display: flex; gap: 8px; align-items: flex-start; padding: 6px 0 2px 22px; cursor: pointer; }
  .bad { color: var(--bad); }
  .tikeys { gap: 6px; margin-top: 4px; }
  .tikeys .row label { width: 110px; }
</style>
