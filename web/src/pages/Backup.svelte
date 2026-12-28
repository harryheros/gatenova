<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { app, restoreDraft, readOnly, toast } from '../lib/store.svelte'
  import { post, ApiError } from '../lib/api'
  import type { BackupPreview } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  let fileInput = $state<HTMLInputElement>()
  let encrypt = $state(false)
  let expPass = $state('')
  let expPass2 = $state('')
  let exporting = $state(false)

  // Restore workflow: read file -> preview (and prompt passphrase if encrypted) -> stage changes
  let rawData = $state('')
  let fileName = $state('')
  let decPass = $state('')
  let preview = $state<BackupPreview | null>(null)
  let needPass = $state(false)
  let busy = $state(false)

  async function download(e?: Event) {
    e?.preventDefault()
    if (readOnly()) return
    if (encrypt) {
      if (expPass.length < 8) { toast('err', 'Passphrase must be at least 8 characters.'); return }
      if (expPass !== expPass2) { toast('err', 'Passphrases do not match.'); return }
    }
    exporting = true
    try {
      const res = await post<{ filename: string; encrypted: boolean; data: string }>('/v1/system/backup/export', { passphrase: encrypt ? expPass : '' })
      const blob = new Blob([res.data], { type: 'application/json' })
      const a = document.createElement('a')
      a.href = URL.createObjectURL(blob)
      a.download = res.filename
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 1000)
      expPass = ''; expPass2 = ''
      toast('ok', res.encrypted ? 'Encrypted backup downloaded.' : 'Backup downloaded.')
    } catch (err) {
      toast('err', (err as Error).message)
    } finally { exporting = false }
  }

  async function pickFile(e: Event) {
    if (readOnly()) return
    const f = (e.target as HTMLInputElement).files?.[0]
    if (!f) return
    fileName = f.name
    rawData = await f.text()
    decPass = ''
    if (fileInput) fileInput.value = ''
    await runPreview('')
  }

  let previewID = ''
  async function runPreview(passphrase: string) {
    previewID = app.latest!.draft_id
    busy = true
    try {
      const res = await post<BackupPreview>('/v1/system/backup/preview', { data: rawData, passphrase })
      if (res.need_passphrase) {
        needPass = true
        preview = null
      } else {
        needPass = false
        preview = res
      }
    } catch (err) {
      const ae = err as ApiError
      toast('err', ae.fields?.length ? `Invalid backup: ${ae.fields[0].path}: ${ae.fields[0].message}` : ae.message || 'Could not read backup.')
      if (!needPass) closeRestore()
    } finally { busy = false }
  }

  async function submitPass(e: Event) {
    e.preventDefault()
    if (!decPass) return
    await runPreview(decPass)
  }

  async function stageRestore() {
    busy = true
    try {
      await restoreDraft('/v1/system/backup/restore', previewID, { data: rawData, passphrase: decPass })
      closeRestore()
      toast('ok', 'Backup staged as pending changes. Review and apply.')
    } catch (err) {
      if ((err as ApiError).status === 409) await runPreview(decPass)
      toast('err', (err as Error).message)
    } finally { busy = false }
  }

  function closeRestore() {
    rawData = ''; fileName = ''; decPass = ''; preview = null; needPass = false
  }
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Backup &amp; Restore</h1><p>Export the configuration (plain or encrypted) and preview changes before restoring.</p></div></div>
  {#if readOnly()}
    <div class="callout"><Icon name="info" /><div>Administrator access is required to download full backups (which include credentials and keys) or restore configurations.</div></div>
  {:else}
    <div class="cols">
      <form class="card card-pad stack" onsubmit={download}>
        <span class="ic"><Icon name="download" size={22} /></span>
        <h3>Download backup</h3>
        <p class="muted">Downloads the running configuration, including credentials and keys. Encrypting with a passphrase protects off-site copies with AES-256-GCM.</p>
        <Toggle bind:checked={encrypt} label="Encrypt backup with a passphrase" />
        {#if encrypt}
          <div class="grid2">
            <div class="field"><label for="bp1">Passphrase</label><input id="bp1" class="input" type="password" autocomplete="new-password" placeholder="At least 8 characters" bind:value={expPass} /></div>
            <div class="field"><label for="bp2">Confirm passphrase</label><input id="bp2" class="input" type="password" autocomplete="new-password" bind:value={expPass2} /></div>
          </div>
        {/if}
        <div><button class="btn primary" disabled={exporting || (encrypt && expPass.length < 8)}><Icon name="download" size={16} />{exporting ? 'Preparing…' : encrypt ? 'Download encrypted (.gnbackup)' : 'Download (.json)'}</button></div>
      </form>
      <div class="card card-pad stack">
        <span class="ic"><Icon name="upload" size={22} /></span>
        <h3>Restore from file</h3>
        <p class="muted">Accepts plain <span class="mono">.json</span> or encrypted <span class="mono">.gnbackup</span> files. Validates and shows a change summary before staging anything.</p>
        <div>
          <button class="btn" disabled={busy} onclick={() => fileInput?.click()}><Icon name="upload" size={16} />{busy ? 'Checking…' : 'Choose file…'}</button>
          <input bind:this={fileInput} type="file" accept=".json,.gnbackup,application/json" hidden onchange={pickFile} />
        </div>
      </div>
    </div>
  {/if}
</div>

{#if needPass}
  <Modal title="Decrypt backup" onclose={closeRestore}>
    <form class="stack" id="decf" onsubmit={submitPass}>
      <p class="muted">Enter the passphrase for <span class="mono brk">{fileName}</span> to validate and preview its changes.</p>
      <div class="field">
        <label for="dp">Passphrase</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="dp" class="input" type="password" autocomplete="off" bind:value={decPass} autofocus />
      </div>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={closeRestore}>Cancel</button>
      <button class="btn primary" form="decf" disabled={busy || !decPass}>{busy ? 'Decrypting…' : 'Unlock & preview'}</button>
    {/snippet}
  </Modal>
{/if}

{#if preview}
  <Modal title="Preview restore" onclose={closeRestore} wide>
    <div class="stack">
      <div class="row wrap meta">
        <span class="badge {preview.encrypted ? 'green' : ''}">{preview.encrypted ? 'Encrypted backup' : 'Plain JSON'}</span>
        <span class="muted">Hostname: <b class="mono">{preview.hostname}</b></span>
        <span class="muted">{preview.wans} WAN · {preview.lans} LAN</span>
      </div>
      {#if preview.changes?.length}
        <p class="muted">Staging this backup will queue <b>{preview.changes.length}</b> {preview.changes.length === 1 ? 'change' : 'changes'}. Nothing takes effect until you click Apply.</p>
        <ul class="diff">
          {#each preview.changes as ch}
            <li><span class="badge">{ch.section}</span><span>{ch.text}</span></li>
          {/each}
        </ul>
        {#if preview.needs_confirm}
          <div class="callout warn"><Icon name="alert" /><div>These changes affect interfaces, firewall, or management access and will require confirmation within the rollback window when applied.</div></div>
        {/if}
      {:else}
        <div class="callout good"><Icon name="check" /><div>This backup matches the running configuration with no differences.</div></div>
      {/if}
    </div>
    {#snippet footer()}
      <button class="btn" onclick={closeRestore}>Cancel</button>
      {#if preview?.changes?.length}
        <button class="btn primary" disabled={busy} onclick={stageRestore}>{busy ? 'Staging…' : 'Stage changes'}</button>
      {/if}
    {/snippet}
  </Modal>
{/if}

<style>
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 18px; align-items: start; }
  h3 { margin: 0; font-size: 16px; font-weight: 600; }
  p { margin: 0; font-size: 13.5px; }
  .brk { overflow-wrap: anywhere; }
  .ic { width: 42px; height: 42px; border-radius: 11px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); flex: none; }
  .meta { gap: 12px; font-size: 13px; flex-wrap: wrap; }
  .diff { list-style: none; margin: 0; padding: 0; max-height: 280px; overflow: auto; border: 1px solid var(--border); border-radius: 10px; }
  .diff li { display: flex; align-items: center; gap: 10px; padding: 9px 12px; font-size: 13.5px; border-bottom: 1px solid var(--row-line); }
  .diff li > :last-child { min-width: 0; overflow-wrap: anywhere; }
  .diff li:last-child { border-bottom: 0; }
  @media (max-width: 900px) { .cols { grid-template-columns: minmax(0, 1fr); } }
</style>
