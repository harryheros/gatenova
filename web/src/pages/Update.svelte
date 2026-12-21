<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { app, toast, ask, saveCandidate, readOnly, fieldErr, refreshStatus } from '../lib/store.svelte'
  import { get, post, api, upload } from '../lib/api'
  import { duration, bytes } from '../lib/format'
  import type { FieldError, StagedUpdate, UpdateInfo } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  let info = $state<UpdateInfo | null>(null)
  let busy = $state(false)
  let out = $state('')
  let installed = $state('') // fallback in case status refresh is still in flight
  const pendingReboot = $derived(info?.installed || app.status?.update_installed || installed)

  // Upload: progress while sending, then the router checks the file.
  let file = $state<File | null>(null)
  let input = $state<HTMLInputElement>()
  let sent = $state(-1) // 0..1 while uploading
  let checking = $state(false)
  const staged = $derived<StagedUpdate | undefined>(info?.staged)

  // Settings (saved to the candidate, applied like any other change).
  const cand = $derived(app.rs!.candidate.update)
  let online = $state(true)
  let url = $state('')
  let errs = $state<FieldError[]>([])
  $effect(() => { app.rev; untrack(() => { online = !cand.offline; url = cand.url }) })
  const dirty = $derived(online === cand.offline || url.trim() !== cand.url)

  async function promptRebootAfterInstall(ver: string) {
    const label = ver ? `GateNova ${ver}` : 'The update'
    if (!(await ask('Reboot to finish update?', `${label} is installed in the spare system slot and takes effect after a reboot. Reboot now?${app.rs?.running.ha?.enabled ? ' In a High Availability pair, install it on both nodes first.' : ''}`, 'Reboot now', false))) return
    try { await post('/v1/system/reboot'); toast('info', 'Rebooting…') }
    catch (e) { toast('err', (e as Error).message) }
  }

  async function load() { try { info = await get<UpdateInfo>('/v1/system/update') } catch (e) { toast('err', (e as Error).message) } }
  async function check() { busy = true; await load(); busy = false }
  async function install() {
    if (!(await ask('Install update', 'GateNova keeps running while writing the update and switches to the new version on the next reboot.', 'Install', false))) return
    const target = info?.available ?? ''
    busy = true
    try {
      out = (await post<{ output: string }>('/v1/system/update')).output
      installed = target
      await Promise.all([load(), refreshStatus().catch(() => {})])
      toast('ok', 'Update installed. Reboot to finish.')
      busy = false
      await promptRebootAfterInstall(info?.installed || target)
    } catch (e) { toast('err', (e as Error).message) } finally { busy = false }
  }

  function pick(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0] ?? null
    if (f && !/\.update$/.test(f.name)) { toast('err', 'Choose a gatenova-<version>.update file.'); file = null; return }
    file = f
  }
  async function send() {
    if (!file) return
    sent = 0; checking = false
    try {
      await upload<StagedUpdate>('/v1/system/update/upload', file, f => { sent = f; checking = f >= 1 })
      file = null
      if (input) input.value = ''
      await load()
    } catch (e) {
      toast('err', (e as Error).message)
    } finally { sent = -1; checking = false }
  }
  async function installStaged() {
    if (!staged) return
    const target = staged.version
    if (!(await ask(`Install GateNova ${target}`, 'It is written to the spare system slot. GateNova keeps running and switches to it on the next reboot; if it fails to start, the current version comes back.', 'Install', false))) return
    busy = true
    try {
      out = (await post<{ output: string }>('/v1/system/update/staged', { version: target })).output
      installed = target
      await Promise.all([load(), refreshStatus().catch(() => {})])
      toast('ok', 'Update installed. Reboot to finish.')
      busy = false
      await promptRebootAfterInstall(target)
    } catch (e) { toast('err', (e as Error).message) } finally { busy = false }
  }
  async function discard() {
    try { await api('DELETE', '/v1/system/update/staged'); await load() } catch (e) { toast('err', (e as Error).message) }
  }
  async function saveSettings() {
    errs = await saveCandidate(c => { c.update = { offline: !online, url: url.trim() } }, 'Saved. Apply to use the new update settings.')
  }
  async function reboot() {
    if (!(await ask('Reboot', 'Reboot GateNova? Internet access stops for about a minute.', 'Reboot'))) return
    try { await post('/v1/system/reboot'); toast('info', 'Rebooting…') }
    catch (e) { toast('err', (e as Error).message) }
  }
  load()
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Update &amp; Power</h1><p>Updates are written to a second system slot. If a new version fails to start, the previous one starts instead.</p></div></div>
  <div class="cols">
    <div class="stack main">
      <div class="card card-pad stack">
        <h3>Software</h3>
        <div class="ver"><span class="muted">Installed</span><b>GateNova {app.status?.system.version ?? info?.current}</b></div>
        <div class="ver"><span class="muted">Kernel</span><span class="mono">{app.status?.system.kernel}</span></div>
        <div class="ver"><span class="muted">Uptime</span><span>{app.status ? duration(app.status.system.uptime_sec) : ''}</span></div>
        {#if pendingReboot}
          <div class="callout good reboot-box">
            <Icon name="check" />
            <div class="rb-txt">GateNova <b>{pendingReboot}</b> is installed in the spare slot. Reboot to switch to it.</div>
            {#if !readOnly()}<button class="btn primary sm" onclick={reboot}><Icon name="power" size={14} />Reboot now</button>{/if}
          </div>
        {/if}
        {#if info?.offline}
          <p class="muted">Online checks are off. Install new versions from an update file.</p>
        {:else if info}
          {#if info.available && info.available !== pendingReboot}<div class="callout good"><Icon name="download" /><div>Version <b>{info.available}</b> is available.</div></div>
          {:else if !pendingReboot}<div class="muted">You're up to date.</div>{/if}
          <div class="row wrap"><button class="btn" disabled={busy} onclick={check}><Icon name="refresh" size={16} />Check for updates</button>
            {#if info.available && info.available !== pendingReboot}<button class="btn primary" disabled={busy || readOnly()} onclick={install}>Install update</button>{/if}</div>
        {/if}
        {#if out}<pre class="out">{out}</pre>{/if}
      </div>

      <div class="card card-pad stack">
        <h3>Install from a file</h3>
        <p class="muted">Upload a <span class="mono">gatenova-&lt;version&gt;.update</span> file from the <a href="https://github.com/harryheros/gatenova/releases" target="_blank" rel="noopener">releases page</a> for offline installations or manual downloads. Only signed GateNova packages newer than the current version are installed.</p>
        {#if staged}
          <div class="staged">
            <Icon name="check" size={18} />
            <div><b>GateNova {staged.version}</b> is ready to install{' · '}<span class="muted">{bytes(staged.size)} · {staged.signed ? 'signature and checksums verified' : 'not checked (dry run)'}</span></div>
          </div>
          <div class="row wrap">
            <button class="btn primary" disabled={busy || readOnly()} onclick={installStaged}>{busy ? 'Installing…' : `Install ${staged.version}`}</button>
            <button class="btn" disabled={busy || readOnly()} onclick={discard}>Remove file</button>
          </div>
        {:else if sent >= 0}
          <div class="prog" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow={Math.round(sent * 100)}><i style="width:{sent * 100}%"></i></div>
          <div class="muted small">{checking ? 'Checking the signature and checksums…' : `Uploading ${Math.round(sent * 100)}%${file ? ` of ${bytes(file.size)}` : ''}`}</div>
        {:else}
          <div class="row pickrow">
            <label class="btn" class:disabled={readOnly()}><Icon name="upload" size={16} />Choose file<input bind:this={input} type="file" accept=".update" onchange={pick} disabled={readOnly()} hidden /></label>
            <span class="fname">{file ? `${file.name} · ${bytes(file.size)}` : 'No file chosen'}</span>
            <button class="btn primary" disabled={!file || readOnly()} onclick={send}>Upload</button>
          </div>
        {/if}
      </div>
    </div>

    <div class="stack">
      <div class="card card-pad stack">
        <h3>Power</h3>
        <p class="muted">Restart GateNova. Settings are kept.</p>
        <div><button class="btn danger" disabled={readOnly()} onclick={reboot}><Icon name="power" size={16} />Reboot</button></div>
      </div>
      <div class="card card-pad stack">
        <h3>Update settings</h3>
        <Toggle bind:checked={online} label="Check for new versions online" disabled={readOnly()} />
        <p class="muted small">Checks daily for new releases. When off, updates are installed only from uploaded files.</p>
        <div class="field">
          <label for="upd-url">Update server</label>
          <input id="upd-url" class="input mono" placeholder="GateNova releases on GitHub" bind:value={url} disabled={!online || readOnly()} class:invalid={fieldErr(errs, 'update.url')} />
          <span class="err">{fieldErr(errs, 'update.url')}</span>
          <span class="hint">Leave empty for official GateNova releases. A local mirror must serve the original signed release files.</span>
        </div>
        <div class="form-actions"><button class="btn primary" disabled={!dirty || readOnly()} onclick={saveSettings}>Save</button></div>
      </div>
    </div>
  </div>
</div>

<style>
  .cols { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 18px; align-items: start; }
  .main { gap: 18px; min-width: 0; }
  h3 { margin: 0; font-size: 16px; font-weight: 600; }
  p { margin: 0; font-size: 13.5px; }
  .ver { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .ver > :last-child { text-align: right; min-width: 0; overflow-wrap: anywhere; }
  .staged { display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border-radius: 10px; background: var(--green-soft); }
  .staged :global(svg) { color: var(--green-text, var(--green)); flex: none; margin-top: 1px; }
  .prog { height: 8px; border-radius: 8px; background: var(--track); overflow: hidden; }
  .prog i { display: block; height: 100%; background: var(--accent); transition: width .2s; }
  .pickrow { align-items: center; flex-wrap: wrap; }
  .fname { flex: 1; min-width: 0; font-size: 13px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .reboot-box { align-items: center; flex-wrap: wrap; }
  .rb-txt { flex: 1; min-width: 180px; }
  label.btn { cursor: pointer; }
  label.btn.disabled { opacity: .5; cursor: default; }
  @media (max-width: 900px) { .cols { grid-template-columns: minmax(0, 1fr); } }
</style>
