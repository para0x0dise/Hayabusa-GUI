// Evidence uploads (server installations): files or folders chosen or dropped in the browser are sent one by one to a
// new folder on the server, which is then added like any other evidence folder.
import { ApiError, call, sessionEnded, TOKEN } from './api';

export type Item = { file: File; path: string };
export type Progress = { files: number; total: number; bytes: number; size: number };
export type Outcome = { dir: string | null; files: number; failed: { path: string; error: string }[] };

const PARALLEL = 3;
const EVTX_MAGIC = 'ElfFile\0';
export const isEvtx = (name: string) => /.\.evtx$/i.test(name);

export function fromInput(list: FileList | null): Item[] {
  return [...(list ?? [])].map((file) => ({ file, path: file.webkitRelativePath || file.name }));
}

/** Dropped files and folders, with their subfolders. The entries must be read before the first wait. */
export async function fromDrop(dt: DataTransfer): Promise<Item[]> {
  const out: Item[] = [];
  const entries: FileSystemEntry[] = [];
  for (const i of dt.items) {
    if (i.kind !== 'file') continue;
    const e = i.webkitGetAsEntry();
    const f = e ? null : i.getAsFile(); // a file without an entry, e.g. dragged out of another program
    if (e) entries.push(e);
    else if (f) out.push({ file: f, path: f.name });
  }
  const walk = async (e: FileSystemEntry, under: string): Promise<void> => {
    const path = under + e.name;
    if (e.isFile) {
      if (isEvtx(e.name)) out.push({ path, file: await new Promise<File>((ok, no) => (e as FileSystemFileEntry).file(ok, no)) });
      return;
    }
    const reader = (e as FileSystemDirectoryEntry).createReader();
    for (;;) {
      // a folder is answered in parts, until an empty one
      const part = await new Promise<FileSystemEntry[]>((ok, no) => reader.readEntries(ok, no));
      if (!part.length) break;
      for (const c of part) await walk(c, path + '/');
    }
  };
  for (const e of entries) await walk(e, '');
  return out;
}

/** The chosen folder itself is not part of the paths ("host name from first folder" then works as for a server folder). */
export function withoutTop(items: Item[]): { items: Item[]; label: string } {
  const top = items[0]?.path.split('/')[0] ?? '';
  if (items.length && items.every((i) => i.path.startsWith(top + '/'))) return { items: items.map((i) => ({ ...i, path: i.path.slice(top.length + 1) })), label: top };
  return { items, label: items.length === 1 ? items[0].file.name.replace(/\.evtx$/i, '') : '' };
}

function send(id: string, it: Item, onbytes: (n: number) => void, signal: AbortSignal): Promise<void> {
  return new Promise((ok, no) => {
    const x = new XMLHttpRequest();
    const stop = () => x.abort();
    const end = (e?: Error) => {
      signal.removeEventListener('abort', stop);
      if (e) no(e);
      else ok();
    };
    x.open('POST', `/upload/${encodeURIComponent(id)}/${it.path.split('/').map(encodeURIComponent).join('/')}`);
    x.setRequestHeader('x-hg-token', TOKEN);
    x.setRequestHeader('content-type', 'application/octet-stream');
    x.upload.onprogress = (e) => onbytes(e.loaded);
    x.onabort = () => end(new ApiError('cancelled', 'cancelled'));
    x.onerror = () => end(new ApiError('the connection to the server was lost, or the file cannot be read', 'offline'));
    x.onload = () => {
      if (x.status === 200) return end();
      if (x.status === 401) sessionEnded();
      let j: any = {};
      try { j = JSON.parse(x.responseText); } catch { /* not from this server */ }
      end(new ApiError(String(j.error ?? `the server answered ${x.status}`).replace(/^[a-z_]+: /, ''), j.code));
    };
    if (signal.aborted) return end(new ApiError('cancelled', 'cancelled'));
    signal.addEventListener('abort', stop);
    x.send(it.file);
  });
}

/** Uploads the .evtx files among `chosen`. Files that fail are listed; the others are kept. Cancelling deletes all. */
export async function upload(chosen: Item[], onprogress: (p: Progress) => void, signal: AbortSignal): Promise<Outcome> {
  const { items, label } = withoutTop(chosen.filter((i) => isEvtx(i.path)));
  const failed: Outcome['failed'] = [];
  const good: Item[] = [];
  for (const it of items) {
    // checked here too: the server would close the connection in the middle of a large file
    const head = await it.file.slice(0, 8).text().catch(() => null);
    if (head === EVTX_MAGIC) good.push(it);
    else failed.push({ path: it.path, error: head === null ? 'the browser cannot read this file' : it.file.size ? 'not a Windows event log' : 'empty file' });
  }
  if (!good.length || signal.aborted) return { dir: null, files: 0, failed };
  const size = good.reduce((n, i) => n + i.file.size, 0);
  const batch = await call('upload.begin', { label, bytes: size });
  const sent = new Map<Item, number>();
  let done = 0;
  const tell = () => onprogress({ files: done, total: good.length, bytes: [...sent.values()].reduce((a, b) => a + b, 0), size });
  tell();
  const queue = [...good];
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let it = queue.shift(); it && !signal.aborted; it = queue.shift()) {
      const item = it;
      try {
        await send(batch.id, item, (n) => { sent.set(item, Math.min(n, item.file.size)); tell(); }, signal);
        sent.set(item, item.file.size);
        done++;
      } catch (e) {
        sent.delete(item);
        if (!signal.aborted) failed.push({ path: item.path, error: e instanceof Error ? e.message : String(e) });
      }
      tell();
    }
  }));
  if (signal.aborted) {
    await call('upload.discard', { id: batch.id });
    return { dir: null, files: 0, failed: [] };
  }
  if (!done) {
    await call('upload.discard', { id: batch.id }).catch(() => {});
    return { dir: null, files: 0, failed };
  }
  const r = await call('upload.finish', { id: batch.id });
  return { dir: r.dir, files: r.files, failed };
}
