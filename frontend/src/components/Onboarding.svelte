<script lang="ts">
  import { app, prefs } from '../lib/state.svelte';
  let step = $state(0);
  // derived: the server's status arrives after this page is first drawn
  const steps = $derived([
    { t: 'Welcome', b: (app.status?.server?.signin_command ? 'Hayabusa GUI runs in your browser, served by your own server. ' : 'Hayabusa GUI runs in your browser, served by a small local server on this computer only (127.0.0.1). ') + 'Hayabusa is the only detection engine: every alert is a Hayabusa detection with its Sigma rule, matched fields and ATT&CK mapping. Evidence files are only ever read, never changed.' },
    { t: '1 · Open a case', b: 'On Cases, create a case from EVTX folders (Hayabusa runs on them), import Hayabusa CSV / JSON results you already have, or reopen a recent case. Your last case reopens by itself next time.' },
    { t: '2 · One time range for every page', b: 'The time range in the header applies everywhere: drag across the Detection timeline or the Search histogram, use the presets (last 1 h / 24 h / 7 d, all) or type a start and end.' },
    { t: '3 · Search like Kibana', b: 'Search is a Discover over every detection: KQL (Level:crit, EventID:4624 and LogonType:10, MitreTactics:*Lateral*) or Lucene, autocomplete of fields and values, filter pills, a histogram, expandable rows and CSV / JSON export.' },
    { t: '4 · Mark what matters', b: 'Right-click any detection on any page: mark its attack phase (suggested from MitreTactics, applied only when you click), a verdict, a note, or add it to the timeline. Ctrl+Z undoes it.' },
    { t: '5 · Build the timeline', b: 'Hayabusa Timeline shows the alerts on the left and the timeline graphic of what you marked on the right. It re-orders itself as you mark earlier or later events. Copy it as an image straight into Word, save PNG / SVG, or redact hostnames, IPs and users first.' },
  ]);
  function done() {
    prefs.onboarded = true;
    app.onboarding = false;
  }
</script>

<div class="modal-bg" role="presentation">
  <div class="modal" role="dialog" aria-label="Getting started" aria-modal="true">
    <div class="mut small">Getting started · {step + 1} / {steps.length}</div>
    <h2 style="margin:6px 0 10px">{steps[step].t}</h2>
    <p style="font-size:14px;line-height:1.6">{steps[step].b}</p>
    <div class="dots">{#each steps as _, i}<span class:on={i === step}></span>{/each}</div>
    <div class="row" style="margin-top:14px">
      <button class="btn ghost" onclick={done}>Skip</button>
      <div class="spacer"></div>
      {#if step > 0}<button class="btn" onclick={() => step--}>Back</button>{/if}
      {#if step < steps.length - 1}<button class="btn primary" onclick={() => step++}>Next</button>{:else}<button class="btn primary" onclick={done}>Start</button>{/if}
    </div>
  </div>
</div>

<style>
  .dots { display: flex; gap: 6px; }
  .dots span { width: 8px; height: 8px; border-radius: 50%; background: var(--line2); }
  .dots span.on { background: var(--accent); }
</style>
