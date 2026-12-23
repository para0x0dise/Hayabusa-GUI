<script lang="ts">
  // Settings: attack phases (names, colours, order, custom phases), defaults, the launcher's port.
  import { app, prefs, saveAsDefault, resetToDefault, toast } from '../lib/state.svelte';
  import { call } from '../lib/api';
  import { DEFAULT_PHASES, inkOn } from '../lib/format';
  import type { Phase } from '../lib/format';

  let phases = $state<Phase[]>(prefs.phases.map((p) => ({ ...p })));
  let port = $state('');
  let info: any = $state(null);
  $effect(() => {
    call('app.info').then((v) => (info = v)).catch(() => {});
  });

  function move(i: number, d: number) {
    const j = i + d;
    if (j < 0 || j >= phases.length) return;
    const p = [...phases];
    [p[i], p[j]] = [p[j], p[i]];
    phases = p;
  }
  function save() {
    const names = phases.map((p) => p.name.trim());
    if (names.some((n) => !n)) return toast('Every phase needs a name', 'error');
    if (new Set(names.map((n) => n.toLowerCase())).size !== names.length) return toast('Two phases have the same name', 'error');
    prefs.phases = phases.map((p) => ({ ...p, name: p.name.trim() }));
    app.settings = false;
    toast('Phases saved', 'ok');
  }
  function add() {
    phases = [...phases, { name: `Phase ${phases.length + 1}`, color: '#7048e8', dark: '#9775fa', custom: true }];
  }
  function factory() {
    phases = DEFAULT_PHASES.map((p) => ({ ...p }));
  }
</script>

<div class="modal-bg" role="presentation" onclick={() => (app.settings = false)}>
  <div class="modal st" role="dialog" aria-modal="true" aria-label="Settings" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
    <h2>Settings</h2>
    <section>
      <h3>Attack phases</h3>
      <p class="mut small">Order is the kill-chain order used by the timeline boxes. Colours: one for light reports, one for the dark theme. Renaming a phase does not change detections already marked with the old name.</p>
      <div class="ph">
        {#each phases as p, i}
          <div class="pr">
            <span class="badge" style="background:{p.color};color:{inkOn(p.color)}">{i + 1}</span>
            <input type="text" bind:value={p.name} aria-label="Phase name" />
            <label class="inline small" title="Colour on light backgrounds (reports)">light <input type="color" bind:value={p.color} aria-label="Colour (light)" /></label>
            <label class="inline small" title="Colour on the dark theme">dark <input type="color" value={p.dark ?? p.color} oninput={(e) => (p.dark = (e.currentTarget as HTMLInputElement).value)} aria-label="Colour (dark)" /></label>
            <button class="btn small ghost" onclick={() => move(i, -1)} disabled={i === 0} aria-label="Move up">↑</button>
            <button class="btn small ghost" onclick={() => move(i, 1)} disabled={i === phases.length - 1} aria-label="Move down">↓</button>
            <button class="btn small ghost" onclick={() => (phases = phases.filter((_, j) => j !== i))} aria-label="Remove {p.name}" title="Remove this phase from the list">✕</button>
          </div>
        {/each}
      </div>
      <div class="row"><button class="btn small" onclick={add}>+ Add phase</button><button class="btn small ghost" onclick={factory}>Factory phases</button><div class="spacer"></div><button class="btn primary" onclick={save}>Save phases</button></div>
    </section>
    <section>
      <h3>Defaults</h3>
      <p class="mut small">"Save as default" keeps the current time range, filters, query, columns, timeline layout and export options, theme, time zone and phase colours. "Default" returns to them. Marks, notes and timeline entries are never reset.</p>
      <div class="row"><button class="btn" onclick={() => saveAsDefault()}>Save as default</button><button class="btn" onclick={() => resetToDefault()}>Default</button></div>
    </section>
    <section>
      <h3>Local server</h3>
      {#if info}<p class="small">Running at <span class="mono">{info.server?.url}</span>{info.server?.signin_command ? '' : ' (127.0.0.1 only)'} · {info.subscribers} window(s) connected · settings in <span class="mono">{info.settings_dir}</span></p>{/if}
      {#if info?.server?.signin_command}
      <p class="mut small">The address and port are part of the server's own configuration. A new sign-in link: <span class="mono">{info.server.signin_command}</span></p>
      {:else}
      <p class="mut small">The port is chosen at random at each start unless you set a fixed one here (takes effect at the next start). A fixed port lets you bookmark the address; you still sign in by starting Hayabusa GUI.</p>
      <div class="row">
        <input type="number" min="1024" max="65535" placeholder="random" bind:value={port} style="width:110px" aria-label="Fixed port" />
        <button class="btn small" onclick={async () => { try { await call('app.set_port', { port: port ? Number(port) : 0 }); toast('Saved: used at the next start', 'ok'); } catch (e) { toast(String(e), 'error'); } }}>Save port</button>
      </div>
      {/if}
    </section>
    <div class="row"><div class="spacer"></div><button class="btn" onclick={() => (app.settings = false)}>Close</button></div>
  </div>
</div>

<style>
  .st { width: min(760px, 94vw); display: grid; gap: 12px; }
  section { border-top: 1px solid var(--line); padding-top: 10px; display: grid; gap: 6px; }
  .ph { display: grid; gap: 4px; max-height: 46vh; overflow: auto; }
  .pr { display: flex; gap: 8px; align-items: center; }
  .pr input[type='text'] { flex: 1; min-width: 0; }
  .badge { width: 26px; text-align: center; border-radius: 4px; font-weight: 700; font-size: 12px; line-height: 22px; }
  input[type='color'] { width: 34px; height: 24px; padding: 0; border: 1px solid var(--line2); background: none; border-radius: 4px; }
</style>
