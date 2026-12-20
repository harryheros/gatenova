<script lang="ts">
  import { app } from '../lib/store.svelte'
  import Icon from './Icon.svelte'

  const tabs = [
    { label: 'Dashboard', icon: 'dashboard', path: '/', match: (r: string) => r === '/' },
    { label: 'Interfaces', icon: 'interfaces', path: '/interfaces/wan', match: (r: string) => /^\/(interfaces|routing|vpn)/.test(r) },
    { label: 'Firewall', icon: 'firewall', path: '/firewall/rules', match: (r: string) => r.startsWith('/firewall') || r === '/status/log' },
    { label: 'Services', icon: 'services', path: '/services/dns', match: (r: string) => r.startsWith('/services') || r === '/status/devices' },
    { label: 'System', icon: 'system', path: '/system/general', match: (r: string) => r.startsWith('/system') || r === '/diagnostics' || r === '/status/events' },
  ]
</script>

<nav class="mnav" aria-label="Main">
  {#each tabs as t}
    <a href={'#' + t.path} class:on={t.match(app.route)} aria-current={t.match(app.route) ? 'page' : undefined}>
      <Icon name={t.icon} size={21} stroke={t.match(app.route) ? 2 : 1.65} />
      <span>{t.label}</span>
    </a>
  {/each}
</nav>

<style>
  .mnav { display: none; }
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) {
    /* A pane of glass floating above the page's bottom edge. */
    .mnav {
      display: grid; grid-template-columns: repeat(5, 1fr); position: fixed; z-index: 22;
      left: max(10px, env(safe-area-inset-left)); right: max(10px, env(safe-area-inset-right));
      bottom: calc(8px + env(safe-area-inset-bottom));
      /* The page's own corners: the card radius outside, and inside it
         the same curve less the padding (concentric). */
      padding: 5px; border-radius: var(--radius); border: 1px solid var(--bar-rim);
      background: var(--bar-glass); backdrop-filter: saturate(180%) blur(24px);
      box-shadow: var(--bar-shadow);
    }
    a {
      display: flex; flex-direction: column; align-items: center; gap: 2px; padding: 4px;
      border-radius: calc(var(--radius) - 5px); color: var(--dim); font-size: 10.5px; font-weight: 500; position: relative; isolation: isolate;
      transition: background .14s, color .14s;
    }
    a.on { color: var(--accent-text); background: var(--accent-soft); font-weight: 600; }
    a:hover { color: var(--text); }
    a::after {
      content: ''; position: absolute; inset: 0; z-index: -1; border-radius: inherit; pointer-events: none;
      background: radial-gradient(60px circle at var(--gx, 50%) var(--gy, 50%), var(--glow-touch), transparent 72%);
      opacity: 0; transition: opacity .3s ease-out;
    }
    a:active::after { opacity: 1; transition-duration: .06s; }
  }
  @media (max-height: 520px) and (max-width: 1000px) {
    .mnav { padding: 3px; bottom: calc(6px + env(safe-area-inset-bottom)); }
    a { flex-direction: row; justify-content: center; gap: 7px; padding: 5px 0; font-size: 12px; border-radius: calc(var(--radius) - 3px); }
  }
</style>
