<script lang="ts">
  // Native pickers in Hayabusa GUI; a small server-side folder browser in browser mode.
  import { call } from '../lib/api';
  import { app, toast } from '../lib/state.svelte';
  let {
    label,
    directory = true,
    multiple = false,
    extensions = [] as string[],
    onpick,
    help = '',
    compact = false,
    action = 'Add',
  }: { label: string; directory?: boolean; multiple?: boolean; extensions?: string[]; onpick: (p: string[]) => void; help?: string; compact?: boolean; action?: string } = $props();
  let browsing = $state(false);
  let dir = $state('');
  let listing: any = $state(null);
  let typed = $state('');

  async function open() {
    browsing = true;
    await list(dir);
  }
  async function list(d: string) {
    try {
      listing = await call('fs.list', { dir: d });
      dir = listing.dir;
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  function choose(p: string) {
    onpick([p]);
    browsing = false;
  }
</script>

<!-- a browser page cannot learn the path of a dropped file: typing / pasting a path is always offered (compact: it
     wraps onto its own line instead of being left out) -->
<span class="row" style="flex-wrap:wrap">
  <button class="btn" onclick={open} title={help || label}>{label}</button>
  <input type="text" placeholder="or type / paste a path" bind:value={typed} style={compact ? 'flex:1;min-width:160px' : 'width:260px'} aria-label="{label}: path" onkeydown={(e) => e.key === 'Enter' && typed && (onpick([typed]), (typed = ''))} />
  <button class="btn small" disabled={!typed} onclick={() => { onpick([typed]); typed = ''; }}>{action}</button>
</span>

{#if browsing && listing}
  <div class="modal-bg" role="presentation" onclick={() => (browsing = false)}>
    <div class="modal" role="dialog" aria-label={label} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
      <h2>{label}</h2>
      <div class="row" style="margin:8px 0">
        <span class="mono grow">{dir || (app.status?.platform?.os === 'linux' ? 'Folders on the server' : 'Drives')}</span>
        {#if listing.parent !== undefined && dir}<button class="btn small" onclick={() => list(listing.parent ?? '')}>Up</button>{/if}
        {#if directory && dir}<button class="btn small primary" onclick={() => choose(dir)}>Use this folder</button>{/if}
      </div>
      <div class="scroll" style="max-height:50vh">
        <table class="grid"><tbody>
          {#each listing.entries as e}
            <tr class="click" onclick={() => (e.dir ? list(e.path) : choose(e.path))}>
              <td>{e.dir ? '📁' : '📄'} {e.name}</td>
              <td class="mut small">{e.dir ? '' : `${(e.size / 1024).toFixed(0)} KB`}</td>
            </tr>
          {/each}
        </tbody></table>
      </div>
      <div class="row" style="margin-top:8px"><div class="spacer"></div><button class="btn" onclick={() => (browsing = false)}>Cancel</button></div>
    </div>
  </div>
{/if}
