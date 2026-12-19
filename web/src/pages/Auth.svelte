<script lang="ts">
  import { app } from '../lib/store.svelte'
  import { post, ApiError } from '../lib/api'
  import type { Me } from '../lib/types'
  import Logo from '../components/Logo.svelte'
  import Icon from '../components/Icon.svelte'
  import AppearanceSwitch from '../components/AppearanceSwitch.svelte'

  const setup = $derived(app.auth.setup_required)
  // Empty: the browser's password manager fills in a saved name, and a
  // router with several accounts has no default one.
  let user = $state('')
  let pw = $state('')
  let pw2 = $state('')
  let code = $state('')
  let ticket = $state('')
  let show = $state(false)
  let err = $state('')
  let busy = $state(false)

  const strength = $derived(pw.length === 0 ? 0 : pw.length < 8 ? 1 : pw.length < 12 ? 2 : /[^a-zA-Z0-9]/.test(pw) || pw.length >= 16 ? 4 : 3)
  type Res = { authenticated: boolean; user?: Me; code_required?: boolean; ticket?: string }

  function done(r: Res) {
    app.me = r.user ?? null
    app.auth = { checked: true, setup_required: false, authenticated: true }
  }
  async function submit(e: Event) {
    e.preventDefault()
    err = ''
    if (setup && pw !== pw2) { err = 'Passwords do not match.'; return }
    busy = true
    try {
      if (ticket) {
        done(await post<Res>('/auth/login/code', { ticket, code }))
        return
      }
      const r = await post<Res>(setup ? '/auth/setup' : '/auth/login', { username: user.trim(), password: pw })
      if (r.code_required && r.ticket) { ticket = r.ticket; pw = ''; return }
      if (setup) app.wizard = true
      done(r)
    } catch (e) {
      const ae = e as ApiError
      err = ae.message
      if (!setup) {
        if (ticket) {
          code = ''
          if (ae.status === 429) ticket = ''
        } else {
          pw = ''
        }
      }
    } finally {
      busy = false
    }
  }
</script>

<div class="wrap">
  <form class="card box" onsubmit={submit}>
    <div class="brand"><Logo size={40} /><span>GateNova</span></div>
    {#if ticket}
      <h1>Two-step verification</h1>
      <p class="muted">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
      <div class="field">
        <label for="code">Code</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="code" class="input mono big-in" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" bind:value={code} autofocus required />
      </div>
    {:else}
      {#if setup}
        <h1>Welcome</h1>
        <p class="muted">Create the administrator account.</p>
      {:else}
        <h1>Sign in</h1>
      {/if}
      <div class="field">
        <label for="user">Username</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="user" class="input" autocomplete="username" autocapitalize="none" spellcheck="false" bind:value={user} required autofocus
          placeholder={setup ? 'e.g. admin' : ''} />
        {#if setup}<div class="hint">Lowercase letters, digits, dots, hyphens, and underscores, starting with a letter.</div>{/if}
      </div>
      <div class="field">
        <label for="pw">Password</label>
        <div class="pw">
          <input id="pw" class="input" type={show ? 'text' : 'password'} bind:value={pw} autocomplete={setup ? 'new-password' : 'current-password'} required />
          <button type="button" class="btn ghost icon" onclick={() => (show = !show)} aria-label={show ? 'Hide password' : 'Show password'}><Icon name={show ? 'eyeOff' : 'eye'} size={17} /></button>
        </div>
        {#if setup}
          <div class="meter"><i class="s{strength}" style="width:{strength * 25}%"></i></div>
          <div class="hint">At least 8 characters.</div>
        {/if}
      </div>
      {#if setup}
        <div class="field">
          <label for="pw2">Confirm password</label>
          <input id="pw2" class="input" type={show ? 'text' : 'password'} bind:value={pw2} autocomplete="new-password" required />
        </div>
      {/if}
    {/if}
    {#if err}<div class="error"><Icon name="alert" size={16} />{err}</div>{/if}
    <button class="btn primary big" disabled={busy || (setup && pw.length < 8)}>{busy ? 'Please wait…' : ticket ? 'Verify' : setup ? 'Create account' : 'Sign in'}</button>
    {#if ticket}<button type="button" class="btn ghost" onclick={() => { ticket = ''; code = ''; err = '' }}>Back</button>{/if}
  </form>
  <AppearanceSwitch />
</div>

<style>
  .big-in { font-size: 20px; letter-spacing: .2em; text-align: center; height: 46px; }
  .wrap { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 20px; padding: 24px; position: relative; overflow: hidden; }
  :global(:root[data-theme='dark']) .wrap::before {
    content: ''; position: absolute; left: 50%; top: -120px; width: 760px; height: 420px; transform: translateX(-50%);
    background: radial-gradient(ellipse at 50% 45%, rgba(34, 211, 238, 0.22) 0%, rgba(14, 165, 233, 0.10) 45%, transparent 72%);
    pointer-events: none;
  }
  .box { width: min(430px, 100%); padding: 34px 32px; display: flex; flex-direction: column; gap: 16px; position: relative; z-index: 1; backdrop-filter: var(--material); -webkit-backdrop-filter: var(--material); }
  .brand { display: flex; align-items: center; gap: 12px; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 6px; }
  .brand :global(.logo) { filter: var(--logo-glow); }
  h1 { margin: 0; font-size: 22px; }
  p { margin: -8px 0 4px; font-size: 13.5px; }
  .pw { position: relative; }
  .pw .btn { position: absolute; right: 3px; top: 3px; }
  .pw .input { padding-right: 42px; }
  .meter { height: 4px; background: var(--track); border-radius: 4px; overflow: hidden; }
  .meter i { display: block; height: 100%; transition: width .2s; }
  .s1 { background: var(--red); } .s2 { background: var(--amber); } .s3 { background: #7cb32b; } .s4 { background: var(--green); }
  .error { display: flex; gap: 8px; align-items: center; color: var(--red-text); font-size: 13.5px; }
  .big { height: 42px; margin-top: 4px; }
</style>
