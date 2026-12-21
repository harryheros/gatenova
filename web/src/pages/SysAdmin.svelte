<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, toast, logout, ask, readOnly } from '../lib/store.svelte'
  import { get, post, put, api } from '../lib/api'
  import { qrPath } from '../lib/wg'
  import { since, clock } from '../lib/format'
  import type { FieldError, Me, SSHKey, CertInfo, APIToken, ACMEConfig } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  let cur = $state(''), pw = $state(''), pw2 = $state('')
  let pwOpen = $state(false), tfaOpen = $state(false)
  const mgmtPort = $derived(app.rs!.running.management.https_port || 443)
  const mgmtHost = $derived(app.rs!.running.lans[0]?.address.split('/')[0] ?? '')
  const mgmtAddr = $derived(mgmtPort === 443 ? `https://${mgmtHost}` : `https://${mgmtHost}:${mgmtPort}`)
  function copy(t: string) { navigator.clipboard?.writeText(t).then(() => toast('ok', 'Copied ' + t)).catch(() => {}) }
  const noSSH = { enabled: false, port: 22, keys_only: false }
  let m = $state({ ssh: { ...noSSH }, ...clone(app.rs!.candidate.management) })
  let errs = $state<FieldError[]>([])
  $effect(() => { app.rev; untrack(() => { m = { ssh: { ...noSSH }, ...clone(app.rs!.candidate.management) } }) })
  const me = $derived(app.me)
  const isAdmin = $derived(me?.role === 'admin')

  async function changePw(e: Event) {
    e.preventDefault()
    if (pw !== pw2) { toast('err', 'New passwords do not match.'); return }
    try { await post('/auth/password', { current: cur, new: pw }); toast('ok', 'Password changed. Other sessions were signed out.'); cur = pw = pw2 = ''; pwOpen = false }
    catch (err) { toast('err', (err as Error).message) }
  }
  async function saveMgmt() {
    const x = clone(m)
    x.https_port = Number(x.https_port)
    x.confirm_seconds = Number(x.confirm_seconds)
    x.ssh = { ...x.ssh!, port: Number(x.ssh!.port) }
    errs = await saveCandidate(c => { c.management = x })
  }
  // --- TLS certificate & ACME ---
  let cert = $state<CertInfo | null>(null)
  let certOpen = $state(false), certPem = $state(''), keyPem = $state(''), certBusy = $state(false)
  let acme = $state<ACMEConfig | null>(null)
  let acmeOpen = $state(false), acmeForm = $state<ACMEConfig>({ enabled: false, domain: '', email: '', ca: 'letsencrypt', directory_url: '', provider: 'cloudflare', webhook_url: '', token: '' }), acmeBusy = $state(false)
  $effect(() => {
    get<CertInfo>('/auth/tls').then(c => (cert = c)).catch(() => {})
    if (isAdmin) get<ACMEConfig>('/auth/acme').then(a => (acme = a)).catch(() => {})
  })
  function openACME() {
    acmeForm = { enabled: false, domain: '', email: '', ca: 'letsencrypt', directory_url: '', provider: 'cloudflare', webhook_url: '', ...(acme ?? {}), token: '' }
    acmeOpen = true
  }
  async function saveACME(e?: Event) {
    e?.preventDefault()
    acmeBusy = true
    try {
      acme = await put<ACMEConfig>('/auth/acme', acmeForm)
      toast('ok', 'ACME settings saved.')
    } catch (err) { toast('err', (err as Error).message) }
    finally { acmeBusy = false }
  }
  async function renewACME() {
    acmeBusy = true
    try {
      acme = await put<ACMEConfig>('/auth/acme', acmeForm)
      const r = await post<{ cert: CertInfo; acme: ACMEConfig }>('/auth/acme/renew')
      cert = r.cert; acme = r.acme; acmeOpen = false
      toast('ok', `Certificate issued and active for ${r.cert.subject}.`)
    } catch (err) { toast('err', (err as Error).message) }
    finally { acmeBusy = false }
  }
  async function installCert(e?: Event) {
    e?.preventDefault()
    certBusy = true
    try {
      cert = await put<CertInfo>('/auth/tls', { cert: certPem.trim(), key: keyPem.trim() })
      certPem = ''; keyPem = ''; certOpen = false
      toast('ok', 'TLS certificate installed and active.')
    } catch (err) { toast('err', (err as Error).message) }
    finally { certBusy = false }
  }
  async function resetCert() {
    if (!(await ask('Reset TLS certificate', 'Remove the custom certificate and switch back to the self-signed certificate?', 'Reset'))) return
    try { cert = await api<CertInfo>('DELETE', '/auth/tls'); toast('ok', 'Reverted to self-signed certificate.') }
    catch (err) { toast('err', (err as Error).message) }
  }
  async function readTextFile(e: Event, setter: (v: string) => void) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0]
    if (!f) return
    setter(await f.text())
  }
  const fmtDate = (iso: string) => iso ? new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—'
  // --- SSH keys of this account ---
  let keys = $state<SSHKey[]>([]), newKey = $state(''), addingKey = $state(false)
  $effect(() => { if (isAdmin) get<SSHKey[]>('/auth/ssh-keys').then(k => (keys = k)).catch(() => {}) })
  async function addKey() {
    try { keys = await post<SSHKey[]>('/auth/ssh-keys', { key: newKey }); newKey = ''; addingKey = false; toast('ok', 'SSH key added.') }
    catch (err) { toast('err', (err as Error).message) }
  }
  async function removeKey(k: SSHKey) {
    if (!(await ask('Remove SSH key', `Remove ${k.comment || k.fingerprint}? It can no longer sign in.`, 'Remove'))) return
    try { keys = await api<SSHKey[]>('DELETE', '/auth/ssh-keys?fingerprint=' + encodeURIComponent(k.fingerprint)) }
    catch (err) { toast('err', (err as Error).message) }
  }
  async function refreshMe() { const a = await get<{ user: Me | null }>('/auth'); app.me = a.user }

  // --- two-step verification ---
  let totp = $state<{ secret: string; uri: string } | null>(null)
  let code = $state('')
  let recovery = $state<string[] | null>(null)
  let offPw = $state(''), turningOff = $state(false)
  async function startTOTP() {
    try { totp = await post<{ secret: string; uri: string }>('/auth/totp/start'); code = '' } catch (err) { toast('err', (err as Error).message) }
  }
  async function enableTOTP(e?: Event) {
    e?.preventDefault()
    if (code.trim().length !== 6) return
    try {
      const r = await post<{ recovery: string[] }>('/auth/totp/enable', { code })
      totp = null; recovery = r.recovery; await refreshMe()
    } catch (err) { toast('err', (err as Error).message) }
  }
  async function disableTOTP() {
    try { await post('/auth/totp/disable', { password: offPw }); turningOff = false; offPw = ''; tfaOpen = false; await refreshMe(); toast('ok', 'Two-step verification is off.') }
    catch (err) { toast('err', (err as Error).message) }
  }
  const qr = $derived(totp ? qrPath(totp.uri) : null)

  // --- API tokens ---
  let tokens = $state<APIToken[]>([])
  let tokOpen = $state(false), tokName = $state(''), tokRole = $state<'viewer' | 'admin'>('viewer'), issuedTok = $state<{ name: string; token: string } | null>(null)
  $effect(() => { if (isAdmin) get<APIToken[]>('/auth/tokens').then(t => (tokens = t)).catch(() => {}) })
  async function createToken(e?: Event) {
    e?.preventDefault()
    if (!tokName.trim()) return
    try {
      const r = await post<{ token: string; item: APIToken; tokens: APIToken[] }>('/auth/tokens', { name: tokName.trim(), role: tokRole })
      tokens = r.tokens; tokOpen = false; tokName = ''; tokRole = 'viewer'
      issuedTok = { name: r.item.name, token: r.token }
    } catch (err) { toast('err', (err as Error).message) }
  }
  async function revokeToken(t: APIToken) {
    if (!(await ask('Revoke API token', `Revoke "${t.name}"? Scripts and Prometheus scrapers using it will lose access immediately.`, 'Revoke'))) return
    try { tokens = await api<APIToken[]>('DELETE', `/auth/tokens/${encodeURIComponent(t.id)}`); toast('ok', 'API token revoked.') }
    catch (err) { toast('err', (err as Error).message) }
  }

  // --- accounts (admins) ---
  let users = $state<Me[]>([])
  $effect(() => { if (isAdmin) get<Me[]>('/auth/users').then(u => (users = u)).catch(() => {}) })
  let add = $state<{ username: string; role: 'admin' | 'viewer'; password: string } | null>(null)
  let reset = $state<{ name: string; password: string } | null>(null)
  async function userCall(method: string, path: string, body?: unknown, ok = '') {
    try { users = await api<Me[]>(method, path, body ?? {}); if (ok) toast('ok', ok); return true } catch (err) { toast('err', (err as Error).message); return false }
  }
  async function create(e?: Event) { e?.preventDefault(); if (add && add.username.trim() && add.password.length >= 8 && await userCall('POST', '/auth/users', add, 'Account created')) add = null }
  async function setRole(u: Me, role: string) { await userCall('PUT', `/auth/users/${encodeURIComponent(u.name)}`, { role }, `${u.name} is now ${role === 'admin' ? 'an administrator' : 'read-only'}`) }
  async function resetPw(e?: Event) { e?.preventDefault(); if (reset && reset.password.length >= 8 && await userCall('PUT', `/auth/users/${encodeURIComponent(reset.name)}`, { password: reset.password }, 'Password reset')) reset = null }
  async function resetTOTP(u: Me) {
    if (await ask('Turn off two-step verification', `${u.name} will sign in with a password only until two-step verification is turned on again.`, 'Turn off')) await userCall('PUT', `/auth/users/${encodeURIComponent(u.name)}`, { reset_totp: true }, 'Two-step verification turned off')
  }
  async function remove(u: Me) {
    if (await ask('Delete account', `Delete ${u.name}? Active sessions for this account will be signed out immediately.`, 'Delete')) await userCall('DELETE', `/auth/users/${encodeURIComponent(u.name)}`, undefined, 'Account deleted')
  }
</script>

{#snippet certCard()}
  {#if cert}
    <div class="card cert"><div class="card-pad cbody">
      <div class="row cert-hd">
        <h3>TLS certificate</h3>
        {#if acme?.enabled}<span class="badge blue">ACME auto-renew</span>{/if}
        {#if cert.expired}<span class="badge red">Expired</span>
        {:else if cert.expiring_soon}<span class="badge amber">Expiring soon</span>
        {:else if cert.custom}<span class="badge green">Custom</span>
        {:else}<span class="badge">Self-signed</span>{/if}
      </div>
      <dl class="certdl">
        <div><dt>Subject</dt><dd class="mono brk">{cert.subject || '—'}</dd></div>
        <div><dt>Issuer</dt><dd class="brk">{cert.issuer || '—'}</dd></div>
        <div><dt>Valid until</dt><dd>{fmtDate(cert.not_after)}</dd></div>
        {#if cert.sans.length}<div><dt>Names / IPs</dt><dd class="mono brk">{cert.sans.join(', ')}</dd></div>{/if}
      </dl>
      {#if acme?.enabled && acme.last_error}<div class="callout warn"><Icon name="alert" /><span>Last ACME renewal failed: {acme.last_error}</span></div>{/if}
      {#if isAdmin}
        <div class="row wrap acts">
          <button class="btn" onclick={openACME}><Icon name="lock" size={15} />Automatic (ACME)</button>
          <button class="btn" onclick={() => (certOpen = true)}><Icon name="upload" size={15} />Upload custom</button>
          {#if cert.custom}<button class="btn ghost" onclick={resetCert}>Use self-signed</button>{/if}
        </div>
      {/if}
    </div></div>
  {/if}
{/snippet}

<div class="page">
  <div class="page-head"><div><h1><PageMark />Administration</h1><p>Accounts, sign-in security, and admin access.</p></div></div>
  <div class="cols">
    <div class="lcol">
    <div class="card card-pad stack">
      <div class="row"><h3 class="grow">Your account</h3><span class="badge {isAdmin ? 'blue' : ''}">{isAdmin ? 'Administrator' : 'Read-only'}</span></div>
      <div class="row ident"><span class="avatar"><Icon name="user" size={22} /></span><div><div class="nm">{me?.name}</div><div class="muted sm">{isAdmin ? 'Can view and change all settings' : 'Can view settings and run diagnostics, but not change them'}</div></div></div>
      <div class="sep"></div>
      <div class="row wrap acts">
        <button class="btn primary" onclick={() => (pwOpen = true)}><Icon name="key" size={16} />Change password</button>
        <button class="btn" onclick={() => (tfaOpen = true)}><Icon name="lock" size={16} />Two-step verification{#if me?.totp}<span class="badge green">On</span>{:else}<span class="badge">Off</span>{/if}</button>
      </div>
    </div>

    <div class="card card-pad stack">
      <h3>Credentials & sessions</h3>
      <div class="stack">
        <div class="row sess"><span class="si"><Icon name="monitor" size={18} /></span><div class="grow"><b>This session</b><div class="sm brk">Signed in from <span class="mono">{me?.ip ?? 'this device'}</span>{#if me?.since}, {since(me.since)} ago{/if}</div><div class="muted sm">Sessions end after 4 hours of inactivity, or 24 hours at most.</div></div><button class="btn" onclick={logout}><Icon name="logout" size={15} />Sign out</button></div>
      {#if isAdmin}
        <div class="sep"></div>
        <div class="stack keys">
          <div class="row"><div class="grow"><b class="grow">SSH keys</b><div class="muted sm">{keys.length ? `${keys.length} ${keys.length === 1 ? 'key' : 'keys'}` : 'For signing in over SSH without a password.'}</div></div>{#if !addingKey}<button class="btn sm" onclick={() => (addingKey = true)}><Icon name="plus" size={15} />Add key</button>{/if}</div>
          {#each keys as k}
            <div class="row key"><div class="grow"><div class="brk">{k.comment || k.type}</div><div class="mono muted brk sm">{k.fingerprint}</div></div><button class="btn ghost icon" title="Remove" onclick={() => removeKey(k)}><Icon name="trash" size={16} /></button></div>
          {/each}
          {#if addingKey}
            <div class="field"><label for="nk">Public key</label><textarea id="nk" class="input mono" rows="3" bind:value={newKey} placeholder="ssh-ed25519 AAAA… you@laptop" spellcheck="false"></textarea><span class="hint">The contents of your .pub file, such as ~/.ssh/id_ed25519.pub.</span></div>
            <div class="row end"><button class="btn" onclick={() => { addingKey = false; newKey = '' }}>Cancel</button><button class="btn primary" onclick={addKey} disabled={!newKey.trim()}>Add</button></div>
          {/if}
        </div>
        <div class="sep"></div>
        <div class="stack keys">
          <div class="row"><div class="grow"><b>API tokens &amp; metrics</b><div class="muted sm">{tokens.length ? `${tokens.length} active ${tokens.length === 1 ? 'token' : 'tokens'}` : 'Bearer tokens for automation and Prometheus scraping at /metrics.'}</div></div><button class="btn sm" onclick={() => (tokOpen = true)}><Icon name="plus" size={15} />Create token</button></div>
          {#each tokens as t}
            <div class="row key"><div class="grow">
              <div class="row tok-hd"><b>{t.name}</b><span class="badge {t.role === 'admin' ? 'blue' : ''}">{t.role === 'admin' ? 'Admin' : 'Read-only'}</span></div>
              <div class="mono muted sm">{t.prefix}… · {t.last_used ? `used ${since(t.last_used)} ago` : 'never used'}</div>
            </div><button class="btn ghost icon" title="Revoke token" onclick={() => revokeToken(t)}><Icon name="trash" size={16} /></button></div>
          {/each}
        </div>
      {/if}
      </div>
    </div>
    {#if !isAdmin}{@render certCard()}{/if}
    </div>

    <div class="rcol">
    <div class="card card-pad stack">
      <h3>Admin access</h3>
      <div class="arow"><div class="grow field"><span class="label">Management address</span><div class="mono">{mgmtAddr}</div><span class="hint">HTTPS on port {mgmtPort}; plain HTTP redirects to it.</span></div><button class="btn sm" onclick={() => copy(mgmtAddr)}><Icon name="copy" size={15} />Copy</button></div>
      <div class="arow"><div class="grow field"><label for="hp">HTTPS port</label><span class="hint">Default is 443. Changing this moves the web interface to the new port after applying.</span><span class="err">{fieldErr(errs, 'management.https_port')}</span></div><input id="hp" class="input num" type="number" min="1" max="65535" bind:value={m.https_port} disabled={readOnly()} class:invalid={fieldErr(errs, 'management.https_port')} /></div>
      <div class="arow"><div class="grow field"><label for="cs">Configuration rollback window (seconds)</label><span class="hint">Changes that may interrupt your access will automatically roll back unless confirmed within this period.</span><span class="err">{fieldErr(errs, 'management.confirm_seconds')}</span></div><input id="cs" class="input num" type="number" min="15" max="600" bind:value={m.confirm_seconds} disabled={readOnly()} class:invalid={fieldErr(errs, 'management.confirm_seconds')} /></div>
      <div class="field"><span class="label">Allowed networks</span>
        <div class="row wrap">{#each app.rs!.candidate.lans as l, i}<label class="row"><input type="checkbox" value={l.id} bind:group={m.allow_lans} disabled={readOnly() || i === 0 || l.role === 'guest' || l.role === 'iot'} />{l.name}</label>{/each}{#if app.rs!.candidate.wireguard.enabled}<label class="row"><input type="checkbox" value="wg" bind:group={m.allow_lans} disabled={readOnly()} />WireGuard VPN</label>{/if}</div>
        <span class="hint">The first LAN can always reach the web interface (anti-lockout). It is never reachable from the internet.</span></div>
      <div class="sep"></div>
      <div class="arow"><div class="grow field"><Toggle bind:checked={m.ssh!.enabled} label="SSH access" disabled={readOnly()} /><span class="hint">The console menu over SSH, for administrators, from the allowed networks above.</span></div>
        {#if m.ssh!.enabled}<div class="field port"><label for="sp">SSH port</label><input id="sp" class="input num" type="number" min="1" max="65535" bind:value={m.ssh!.port} disabled={readOnly()} class:invalid={fieldErr(errs, 'management.ssh.port')} /></div>{/if}</div>
      {#if m.ssh!.enabled}
        <span class="err">{fieldErr(errs, 'management.ssh.port')}</span>
        <label class="row chk box"><input type="checkbox" bind:checked={m.ssh!.keys_only} disabled={readOnly()} />Public keys only (no passwords)</label>
        {#if m.ssh!.keys_only && !keys.length}<div class="callout warn"><Icon name="alert" /><span>Add an SSH key under Credentials & sessions first, or no one can sign in over SSH.</span></div>{/if}
      {/if}
      {#if isAdmin}<div class="form-actions"><button class="btn primary" onclick={saveMgmt}>Save</button></div>{/if}
    </div>
    </div>

    {#if isAdmin}
      {@render certCard()}
      <div class="card stack accts">
        <div class="row hd"><h3 class="grow">Accounts</h3><button class="btn sm" onclick={() => (add = { username: '', role: 'viewer', password: '' })}><Icon name="plus" size={15} />Add account</button></div>
        <div class="table-wrap"><table class="t tcards">
          <thead><tr><th>Name</th><th>Role</th><th>Two-step verification</th><th>Last sign-in</th><th></th></tr></thead>
          <tbody>
            {#each users as u}
              <tr>
                <td data-label="Name"><b>{u.name}</b>{#if u.name === me?.name}<span class="muted">&nbsp;(you)</span>{/if}</td>
                <td data-label="Role"><select class="input role" aria-label={`Role of ${u.name}`} value={u.role} disabled={u.name === me?.name} onchange={(e) => setRole(u, (e.currentTarget as HTMLSelectElement).value)}><option value="admin">Administrator</option><option value="viewer">Read-only</option></select></td>
                <td data-label="Two-step verification">{#if u.totp}<span class="badge green">On</span>{:else}<span class="badge">Off</span>{/if}</td>
                <td data-label="Last sign-in" class="muted">{u.last_login ? clock(u.last_login) : 'Never'}</td>
                <td class="actions">
                  {#if u.name !== me?.name}
                    <button class="btn ghost icon" title="Reset password" onclick={() => (reset = { name: u.name, password: '' })}><Icon name="key" size={16} /></button>
                    {#if u.totp}<button class="btn ghost icon" title="Turn off two-step" onclick={() => resetTOTP(u)}><Icon name="lock" size={16} /></button>{/if}
                    <button class="btn ghost icon" title="Delete" onclick={() => remove(u)}><Icon name="trash" size={16} /></button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table></div>
        <p class="muted sm pad">Read-only accounts see every page and can run diagnostics, but cannot change settings. Passwords and keys are hidden from them.</p>
      </div>
    {/if}
  </div>
</div>

{#if totp && qr}
  <Modal title="Turn on two-step verification" onclose={() => (totp = null)}>
    <form class="stack" id="totpf" onsubmit={enableTOTP}>
      <ol class="muted steps"><li>Scan this code with your authenticator app.</li><li>Enter the 6-digit code it shows.</li></ol>
      <div class="qr"><svg viewBox={`-2 -2 ${qr.size + 4} ${qr.size + 4}`} role="img" aria-label="QR code for the authenticator app"><rect x="-2" y="-2" width={qr.size + 4} height={qr.size + 4} fill="#fff" /><path d={qr.d} fill="#000" /></svg></div>
      <div class="muted sm center">Can't scan? Enter this key: <span class="mono brk">{totp.secret}</span></div>
      <!-- svelte-ignore a11y_autofocus -->
      <input class="input mono code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" bind:value={code} autofocus />
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (totp = null)}>Cancel</button>
      <button class="btn primary" form="totpf" disabled={code.trim().length !== 6}>Turn on</button>
    {/snippet}
  </Modal>
{/if}

{#if pwOpen}
  <Modal title="Change password" onclose={() => (pwOpen = false)}>
    <form class="stack" id="pwf" onsubmit={changePw}>
      <div class="field"><label for="c">Current password</label><input id="c" class="input" type="password" autocomplete="current-password" bind:value={cur} /></div>
      <div class="field"><label for="n">New password</label><input id="n" class="input" type="password" autocomplete="new-password" bind:value={pw} /></div>
      <div class="field"><label for="n2">Confirm new password</label><input id="n2" class="input" type="password" autocomplete="new-password" bind:value={pw2} /></div>
      <span class="hint">At least 8 characters. Signs out your other sessions.</span>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (pwOpen = false)}>Cancel</button>
      <button class="btn primary" form="pwf" disabled={!cur || pw.length < 8}>Change password</button>
    {/snippet}
  </Modal>
{/if}

{#if tfaOpen}
  <Modal title="Two-step verification" onclose={() => { tfaOpen = false; turningOff = false }}>
    <div class="stack">
      <div class="row"><span class="grow">A code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…) at every sign-in. Works without a phone signal.</span>{#if me?.totp}<span class="badge green">On</span>{:else}<span class="badge">Off</span>{/if}</div>
      {#if me?.totp}
        {#if turningOff}
          <div class="row"><input class="input" type="password" placeholder="Your password" autocomplete="current-password" bind:value={offPw} /><button class="btn danger" disabled={!offPw} onclick={disableTOTP}>Turn off</button></div>
        {:else}<div><button class="btn" onclick={() => (turningOff = true)}>Turn off…</button></div>{/if}
      {:else}
        <div><button class="btn primary" onclick={() => { tfaOpen = false; startTOTP() }}><Icon name="lock" size={16} />Turn on</button></div>
      {/if}
    </div>
  </Modal>
{/if}

{#if recovery}
  <Modal title="Save your recovery codes" onclose={() => (recovery = null)}>
    <div class="stack">
      <p class="muted sm">Each code signs you in once if you lose your phone. They are shown only once; store them somewhere safe.</p>
      <div class="codes mono">{#each recovery as c}<span>{c}</span>{/each}</div>
      <div class="callout"><Icon name="info" /><div>Locked out completely? The console (screen and keyboard) can reset sign-in.</div></div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => navigator.clipboard?.writeText(recovery!.join('\n')).then(() => toast('ok', 'Copied'))}><Icon name="copy" size={16} />Copy</button>
      <button class="btn primary" onclick={() => (recovery = null)}>I saved them</button>
    {/snippet}
  </Modal>
{/if}

{#if add}
  <Modal title="Add account" onclose={() => (add = null)}>
    <form class="stack" id="addf" onsubmit={create}>
      <div class="grid2">
        <div class="field"><label for="au">Username</label><input id="au" class="input" autocapitalize="none" spellcheck="false" bind:value={add.username} /></div>
        <div class="field"><label for="ar">Role</label><select id="ar" class="input" bind:value={add.role}><option value="viewer">Read-only</option><option value="admin">Administrator</option></select></div>
      </div>
      <div class="field"><label for="ap">Password</label><input id="ap" class="input" type="password" autocomplete="new-password" bind:value={add.password} /><span class="hint">At least 8 characters. The user can change it after signing in.</span></div>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (add = null)}>Cancel</button>
      <button class="btn primary" form="addf" disabled={!add!.username.trim() || add!.password.length < 8}>Create</button>
    {/snippet}
  </Modal>
{/if}

{#if reset}
  <Modal title={`Reset password for ${reset.name}`} onclose={() => (reset = null)}>
    <form class="field" id="rstf" onsubmit={resetPw}><label for="rp">New password</label><input id="rp" class="input" type="password" autocomplete="new-password" bind:value={reset.password} /><span class="hint">All active sessions for this account will be signed out.</span></form>
    {#snippet footer()}
      <button class="btn" onclick={() => (reset = null)}>Cancel</button>
      <button class="btn primary" form="rstf" disabled={reset!.password.length < 8}>Reset</button>
    {/snippet}
  </Modal>
{/if}

{#if tokOpen}
  <Modal title="Create API token" onclose={() => (tokOpen = false)}>
    <form class="stack" id="tokf" onsubmit={createToken}>
      <div class="field"><label for="tn">Name</label><input id="tn" class="input" placeholder="Prometheus scraper" bind:value={tokName} /></div>
      <div class="field"><label for="tr">Access level</label>
        <select id="tr" class="input" bind:value={tokRole}>
          <option value="viewer">Read-only (GET API &amp; /metrics)</option>
          <option value="admin">Administrator (full API access)</option>
        </select>
        <span class="hint">Use Read-only for Prometheus, Grafana, and monitoring tools.</span>
      </div>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (tokOpen = false)}>Cancel</button>
      <button class="btn primary" form="tokf" disabled={!tokName.trim()}>Create token</button>
    {/snippet}
  </Modal>
{/if}

{#if issuedTok}
  <Modal title={`Token created: ${issuedTok.name}`} onclose={() => (issuedTok = null)}>
    <div class="stack">
      <div class="callout warn"><Icon name="alert" /><div>Copy this token now. It is stored as a one-way hash and cannot be displayed again.</div></div>
      <div class="row tok-box"><code class="mono brk grow">{issuedTok.token}</code><button class="btn sm" onclick={() => copy(issuedTok!.token)}><Icon name="copy" size={15} />Copy</button></div>
      <div class="field"><span class="label">Prometheus / curl example</span>
        <pre class="out">curl -k -H "Authorization: Bearer {issuedTok.token}" {mgmtAddr}/metrics</pre>
      </div>
    </div>
    {#snippet footer()}
      <button class="btn primary" onclick={() => (issuedTok = null)}>Done</button>
    {/snippet}
  </Modal>
{/if}

{#if acmeOpen}
  <Modal title="Automatic TLS certificate (ACME DNS-01)" onclose={() => (acmeOpen = false)} wide>
    <form class="stack" id="acmef" onsubmit={saveACME}>
      <p class="muted sm">Automatically obtains and renews a trusted HTTPS certificate via DNS-01 validation — no inbound internet port required. Certificates renew automatically 30 days before expiry.</p>
      <Toggle bind:checked={acmeForm.enabled} label="Enable automatic ACME renewal" />
      {#if acmeForm.enabled}
        <div class="grid2">
          <div class="field"><label for="ad">Domain</label><input id="ad" class="input mono" placeholder="fw.example.com" bind:value={acmeForm.domain} /></div>
          <div class="field"><label for="ae">Contact email (optional)</label><input id="ae" class="input" type="email" placeholder="ops@example.com" bind:value={acmeForm.email} /></div>
        </div>
        <div class="grid2">
          <div class="field"><label for="aca">Certificate authority</label>
            <select id="aca" class="input" bind:value={acmeForm.ca}>
              <option value="letsencrypt">Let's Encrypt</option>
              <option value="staging">Let's Encrypt (staging / test)</option>
              <option value="custom">Custom ACME directory</option>
            </select>
          </div>
          <div class="field"><label for="apv">DNS-01 provider</label>
            <select id="apv" class="input" bind:value={acmeForm.provider}>
              <option value="cloudflare">Cloudflare API token</option>
              <option value="webhook">Custom HTTPS webhook</option>
            </select>
          </div>
        </div>
        {#if acmeForm.ca === 'custom'}
          <div class="field"><label for="adir">ACME directory URL</label><input id="adir" class="input mono" placeholder="https://ca.corp.example/acme/acme/directory" bind:value={acmeForm.directory_url} /></div>
        {/if}
        {#if acmeForm.provider === 'webhook'}
          <div class="field"><label for="awh">DNS webhook URL</label><input id="awh" class="input mono" placeholder="https://dns-hook.example.com/acme" bind:value={acmeForm.webhook_url} /><span class="hint">Receives JSON POST with action ("present" or "cleanup"), domain, fqdn, and value.</span></div>
        {/if}
        <div class="field">
          <label for="atk">{acmeForm.provider === 'cloudflare' ? 'Cloudflare API token' : 'Bearer token (optional)'}</label>
          <input id="atk" class="input mono" type="password" autocomplete="new-password" placeholder={acme?.has_token ? '(saved — leave blank to keep)' : 'Enter API token'} bind:value={acmeForm.token} />
          {#if acmeForm.provider === 'cloudflare'}<span class="hint">Requires Zone:Read and DNS:Edit permissions for the domain's zone.</span>{/if}
        </div>
      {/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (acmeOpen = false)}>Cancel</button>
      <button class="btn" form="acmef" disabled={acmeBusy}>Save</button>
      {#if acmeForm.enabled}<button class="btn primary" disabled={acmeBusy || !acmeForm.domain.trim()} onclick={renewACME}>{acmeBusy ? 'Issuing…' : 'Issue / renew now'}</button>{/if}
    {/snippet}
  </Modal>
{/if}

{#if certOpen}
  <Modal title="Install custom TLS certificate" onclose={() => (certOpen = false)} wide>
    <form class="stack" id="certf" onsubmit={installCert}>
      <p class="muted sm">Upload or paste a PEM-encoded server certificate (including any intermediate chain) and its matching private key. The new certificate activates immediately with no downtime, and DNS names in the certificate are allowed automatically.</p>
      <div class="field">
        <div class="row"><label for="pem-crt" class="label grow">Certificate chain (PEM)</label><label class="btn ghost sm pick"><Icon name="upload" size={14} />Load file<input type="file" accept=".crt,.pem,.cer" onchange={(e) => readTextFile(e, v => (certPem = v))} hidden /></label></div>
        <textarea id="pem-crt" class="input mono" rows="5" bind:value={certPem} placeholder="-----BEGIN CERTIFICATE-----&#10;…" spellcheck="false"></textarea>
      </div>
      <div class="field">
        <div class="row"><label for="pem-key" class="label grow">Private key (PEM)</label><label class="btn ghost sm pick"><Icon name="upload" size={14} />Load file<input type="file" accept=".key,.pem" onchange={(e) => readTextFile(e, v => (keyPem = v))} hidden /></label></div>
        <textarea id="pem-key" class="input mono" rows="5" bind:value={keyPem} placeholder="-----BEGIN PRIVATE KEY-----&#10;…" spellcheck="false"></textarea>
      </div>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (certOpen = false)}>Cancel</button>
      <button class="btn primary" form="certf" disabled={certBusy || !certPem.trim() || !keyPem.trim()}>{certBusy ? 'Installing…' : 'Install certificate'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .sep { height: 1px; background: var(--border); }
  .accts { padding: 0 0 6px; grid-column: 1 / -1; }
  .accts .hd { padding: 18px 22px 0; }
  .pad { padding: 0 22px 12px; }
  .role { height: 32px; width: 150px; }
  .qr { align-self: center; width: min(220px, 60vw); padding: 8px; background: #fff; border-radius: 12px; border: 1px solid var(--border); }
  .qr svg { display: block; width: 100%; height: auto; shape-rendering: crispEdges; }
  .steps { margin: 0; padding-left: 20px; font-size: 13.5px; }
  .center { text-align: center; }
  .brk { overflow-wrap: anywhere; }
  .code { font-size: 20px; letter-spacing: .2em; text-align: center; height: 46px; }
  .codes { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px 16px; padding: 14px; background: var(--card-2); border-radius: 10px; font-size: 15px; text-align: center; }
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 18px; }
  @media (max-width: 1000px) { .cols { grid-template-columns: minmax(0, 1fr); } }
  h3 { margin: 0; font-size: 16px; font-weight: 600; }
  .sm { margin: 0; font-size: 13px; }
  .wrap { flex-wrap: wrap; gap: 18px; }
  .cert-hd { flex-wrap: wrap; gap: 8px 10px; }
  .ident { gap: 14px; }
  .acts { gap: 10px; }
  .acts .badge { margin-left: 6px; }
  .arow { display: flex; align-items: flex-start; gap: 16px; }
  .num { width: 96px; flex: none; }
  .port { flex: none; }
  .box { padding: 10px 12px; border: 1px solid var(--border); border-radius: 10px; height: auto; }
  /* Both columns end on one line, however many keys or options they show:
     the last card of the shorter one grows. */
  .lcol, .rcol { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
  .lcol > :global(:last-child), .rcol > :last-child { flex: 1 0 auto; }
  .rcol .form-actions { margin-top: auto; }
  /* The certificate: a list in a column, one line across the page. */
  .cert { grid-column: 1 / -1; container-type: inline-size; }
  .cbody { display: grid; gap: 14px; }
  .certdl { display: grid; gap: 6px; margin: 0; font-size: 13px; }
  .certdl > div { display: grid; grid-template-columns: 96px minmax(0, 1fr); gap: 12px; }
  .certdl dt { color: var(--muted); }
  .certdl dd { margin: 0; }
  @container (min-width: 760px) {
    .cbody { grid-template-columns: minmax(0, 1fr) auto; align-items: center; }
    .cbody > * { grid-column: 1 / -1; }
    .cbody > .cert-hd { grid-column: 1; }
    .cbody > .acts { grid-column: 2; grid-row: 1; }
    .certdl { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto minmax(0, 1.7fr); gap: 0 28px; }
    .certdl > div { display: block; }
    .certdl dt { font-size: 12px; margin-bottom: 3px; }
  }
  .pick { cursor: pointer; }
  .tok-hd { gap: 8px; }
  .tok-box { padding: 10px 12px; border-radius: 10px; background: var(--card-2); border: 1px solid var(--border); gap: 10px; }
  pre.out { margin: 0; font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
  .avatar { width: 44px; height: 44px; border-radius: 12px; background: var(--card-2); display: grid; place-items: center; color: var(--muted); flex: none; }
  .nm { font-size: 17px; font-weight: 600; }
  .sess { align-items: flex-start; gap: 12px; }
  .si { color: var(--muted); padding-top: 2px; flex: none; }
  .key { padding: 6px 0; border-top: 1px solid var(--border); }
  .keys .end { justify-content: flex-end; }
  .chk { height: 38px; gap: 8px; }
  @media (max-width: 640px) {
    .accts .hd { padding: 14px 14px 0; }
    .pad { padding: 0 14px 10px; }
    .sess { flex-wrap: wrap; }
  }
</style>
