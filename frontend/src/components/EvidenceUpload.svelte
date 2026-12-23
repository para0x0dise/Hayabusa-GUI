<script lang="ts">
  // Upload of .evtx files from this computer to a server installation (shown when the server offers it).
  import { onDestroy } from 'svelte';
  import { fmtBytes, fmtNum } from '../lib/format';
  import { toast } from '../lib/state.svelte';
  import { fromDrop, fromInput, isEvtx, upload } from '../lib/upload';
  import type { Item, Outcome, Progress } from '../lib/upload';
  let { onpick, busy = $bindable(false) }: { onpick: (p: string[]) => void; busy?: boolean } = $props();
  let files: HTMLInputElement | undefined = $state();
  let folder: HTMLInputElement | undefined = $state();
  let over = $state(false);
  let prog = $state<Progress | null>(null);
  let failed: Outcome['failed'] = $state([]);
  let abort: AbortController | null = null;
  const pct = $derived(prog?.size ? Math.floor((100 * prog.bytes) / prog.size) : 0);

  async function run(read: Promise<Item[]> | Item[]) {
    if (busy) return toast('Wait for the running upload to finish, or cancel it.', 'info');
    busy = true;
    failed = [];
    abort = new AbortController();
    const signal = abort.signal;
    try {
      const items = (await read).filter((i) => isEvtx(i.path));
      if (!items.length) return toast('No .evtx files in what you chose. Extract archives (.zip) first.', 'error');
      const r = await upload(items, (p) => (prog = p), signal);
      if (signal.aborted) return toast('Upload cancelled: nothing was kept on the server', 'info');
      failed = r.failed;
      if (r.dir) {
        onpick([r.dir]);
        toast(`Uploaded ${fmtNum(r.files)} file${r.files === 1 ? '' : 's'} to ${r.dir}`, r.failed.length ? 'info' : 'ok');
      }
    } catch (e) {
      toast(String(e instanceof Error ? e.message : e).replace(/^[a-z_]+: /, ''), 'error');
    } finally {
      busy = false;
      prog = null;
      abort = null;
    }
  }
  function chosen(e: Event) {
    const el = e.currentTarget as HTMLInputElement;
    const items = fromInput(el.files);
    el.value = ''; // the same choice again must count as a change
    if (items.length) run(items);
  }
  /** also called for files dropped on the surrounding panel */
  export function drop(e: DragEvent) {
    over = false;
    if (e.dataTransfer) run(fromDrop(e.dataTransfer));
  }
  onDestroy(() => abort?.abort());
</script>

<svelte:window onbeforeunload={(e) => { if (busy) e.preventDefault(); }} />

<div class="up" class:over role="group" aria-label="Upload evidence" ondragover={(e) => { e.preventDefault(); over = true; }} ondragleave={() => (over = false)} ondrop={(e) => { e.preventDefault(); e.stopPropagation(); drop(e); }}>
  {#if busy}
    <div class="row">
      <div class="progress big grow" role="progressbar" aria-label="Upload" aria-valuemin="0" aria-valuemax="100" aria-valuenow={pct}><div style="width:{pct}%"></div><span>{pct}%</span></div>
      <button class="btn small" onclick={() => abort?.abort()}>Cancel upload</button>
    </div>
    <div class="small mut">{#if prog}Uploading: {fmtNum(prog.files)} of {fmtNum(prog.total)} files, {fmtBytes(prog.bytes)} of {fmtBytes(prog.size)}. Keep this page open.{:else}Reading the files…{/if}</div>
  {:else}
    <div class="row">
      <button class="btn" onclick={() => files?.click()} title="Send .evtx files from this computer to the server">Upload .evtx files…</button>
      <button class="btn" onclick={() => folder?.click()} title="Send every .evtx file of a folder and its subfolders to the server">Upload a folder…</button>
      <span class="small mut">or drop files and folders from your computer here</span>
    </div>
  {/if}
  {#if failed.length}
    <div class="banner err small" role="alert">
      <b>{fmtNum(failed.length)} file{failed.length === 1 ? ' was' : 's were'} not uploaded</b> and will not be analysed:
      <ul class="mono">{#each failed.slice(0, 20) as f}<li>{f.path}: {f.error}</li>{/each}{#if failed.length > 20}<li>and {fmtNum(failed.length - 20)} more</li>{/if}</ul>
    </div>
  {/if}
  <input type="file" multiple accept=".evtx" bind:this={files} onchange={chosen} hidden aria-label="Files to upload" />
  <input type="file" webkitdirectory bind:this={folder} onchange={chosen} hidden aria-label="Folder to upload" />
</div>

<style>
  .up { display: flex; flex-direction: column; gap: 6px; border: 1px dashed var(--line2); border-radius: var(--radius); padding: 8px 10px; }
  .up.over { border-color: var(--accent); background: var(--hover); }
  ul { margin: 4px 0 0; padding-left: 18px; }
</style>
