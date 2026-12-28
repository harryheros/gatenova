<script lang="ts">
  import { app, confirmChanges, refreshState, revertChanges } from '../lib/store.svelte'
  import Icon from './Icon.svelte'

  const c = $derived(app.latest?.confirm)
  let now = $state(Date.now())
  $effect(() => {
    if (!c) return
    now = Date.now()
    const t = setInterval(() => (now = Date.now()), 250)
    return () => clearInterval(t)
  })
  const left = $derived(c ? Math.max(0, Math.ceil((new Date(c.deadline).getTime() - now) / 1000)) : 0)
  // The window the router actually gave this change (longer than the
  // setting when a LAN address changed).
  const total = $derived(c?.seconds || app.latest?.running.management.confirm_seconds || 60)
  const progress = $derived(Math.min(1, Math.max(0, left / Math.max(1, total))))
  const urgency = $derived(left <= 10 ? 'crit' : left <= 20 ? 'warn' : '')
  let busy = $state(false)
  let refreshedOnZero = false
  $effect(() => {
    if (!c) { refreshedOnZero = false; return }
    if (left === 0 && !refreshedOnZero) {
      refreshedOnZero = true
      refreshState().catch(() => {})
    }
  })

  function validIPv4(s: string): boolean {
    const parts = s.split('.')
    return parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  }
  // After a LAN address change this page's address stops working.
  const newHost = $derived(app.latest?.candidate.lans[0]?.address.split('/')[0] ?? '')
  const newPort = $derived(app.latest?.candidate.management.https_port || 443)
  const newUrl = $derived(validIPv4(newHost) ? `https://${newHost}${newPort === 443 ? '' : `:${newPort}`}/` : '')
  const moved = $derived(validIPv4(location.hostname) && newUrl !== '' && newHost !== location.hostname)

  async function keep(id: string) { busy = true; await confirmChanges(id); busy = false }
  async function revert(id: string) { busy = true; await revertChanges(id); busy = false }
</script>

{#if c}
  {#key c.id}
  {@const id = c.id}
  <div class="backdrop">
    <div class="box card" role="alertdialog" aria-modal="true" aria-labelledby="cf-t" aria-describedby="cf-d">
      <div class="ring {urgency}">
        <svg viewBox="0 0 80 80" width="88" height="88">
          <circle class="trk" cx="40" cy="40" r="34" stroke-width="6" fill="none" />
          <circle class="arc" cx="40" cy="40" r="34" stroke-width="6" fill="none" stroke-linecap="round"
            stroke-dasharray={2 * Math.PI * 34} stroke-dashoffset={2 * Math.PI * 34 * (1 - progress)} transform="rotate(-90 40 40)" />
        </svg>
        <span>{left}</span>
      </div>
      <h2 id="cf-t">Keep these changes?</h2>
      <p id="cf-d" class="muted">The new settings are active. If you do not confirm within {left} {left === 1 ? 'second' : 'seconds'}, the previous settings come back automatically. If this page stops responding, wait for the rollback to complete.</p>
      <ul>{#each c.changes as ch}<li>{ch.text}</li>{/each}</ul>
      {#if moved}
        <div class="callout move"><Icon name="info" /><div>GateNova's address changed to <b>{newHost}</b>. Reconnect your device to obtain a new IP address, then open <a href={newUrl}>{newUrl.replace(/\/$/, '')}</a>, sign in, and confirm the change.</div></div>
      {/if}
      <div class="row btns">
        <button class="btn" disabled={busy} onclick={() => revert(id)}><Icon name="history" size={16} />Revert now</button>
        <button class="btn primary" disabled={busy} onclick={() => keep(id)}><Icon name="check" size={16} />Keep changes</button>
      </div>
    </div>
  </div>
  {/key}
{/if}

<style>
  .trk { stroke: var(--track); }
  .arc { stroke: var(--accent); transition: stroke-dashoffset .25s linear, stroke .2s ease; }
  .ring.warn .arc { stroke: var(--amber); }
  .ring.crit .arc { stroke: var(--red); }
  .ring.crit span { color: var(--red-text); }
  .backdrop {
    position: fixed; inset: 0; z-index: 55; background: var(--overlay); backdrop-filter: blur(6px);
    display: flex; align-items: center; justify-content: center; overflow: hidden; overscroll-behavior: contain;
    padding: max(16px, env(safe-area-inset-top)) max(16px, env(safe-area-inset-right)) max(16px, env(safe-area-inset-bottom)) max(16px, env(safe-area-inset-left));
  }
  .box { width: min(460px, 100%); max-height: 100%; overflow-y: auto; -webkit-overflow-scrolling: touch; overscroll-behavior: contain; padding: 28px; text-align: center; }
  .ring { position: relative; width: 88px; height: 88px; margin: 0 auto 10px; }
  .ring span { position: absolute; inset: 0; display: grid; place-items: center; font-size: 26px; font-weight: 650; font-variant-numeric: tabular-nums; }
  h2 { margin: 6px 0 6px; font-size: 19px; }
  p { margin: 0 0 14px; font-size: 13.5px; }
  ul { text-align: left; margin: 0 0 20px; padding: 12px 14px 12px 32px; background: var(--card-2); border: 1px solid var(--border); border-radius: 10px; font-size: 13.5px; display: flex; flex-direction: column; gap: 4px; }
  .btns { justify-content: center; flex-wrap: wrap; }
  .move { text-align: left; margin: -6px 0 18px; }
  .btns .btn { min-width: 150px; height: 40px; }
  @media (max-width: 480px) {
    .box { padding: 22px 18px; }
    .btns .btn { flex: 1 1 130px; min-width: 0; }
  }
</style>
