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
    .mnav {
      display: grid; grid-template-columns: repeat(5, 1fr); position: fixed; left: 0; right: 0; bottom: 0; z-index: 22;
      background: var(--topbar); backdrop-filter: saturate(180%) blur(20px); -webkit-backdrop-filter: saturate(180%) blur(20px);
      border-top: 1px solid var(--border);
      padding: 6px 4px calc(6px + env(safe-area-inset-bottom));
    }
    :global(:root[data-theme='dark']) .mnav { background: #0a1c3f; backdrop-filter: none; -webkit-backdrop-filter: none;
    }
    a {
      display: flex; flex-direction: column; align-items: center; gap: 3px; padding: 5px 4px; margin: 0 2px;
      border-radius: 10px; color: var(--dim); font-size: 10.5px; font-weight: 500; position: relative;
      transition: background .14s, color .14s;
    }
    a.on { color: var(--accent-text); background: var(--accent-soft); font-weight: 600; }
    a.on::before { content: ''; position: absolute; top: 0; left: 25%; right: 25%; height: 2px; border-radius: 2px; background: var(--cyan); }
    a:hover { color: var(--text); }
  }
  @media (max-height: 520px) and (max-width: 1000px) {
    .mnav { padding-top: 3px; padding-bottom: calc(3px + env(safe-area-inset-bottom)); padding-left: env(safe-area-inset-left); padding-right: env(safe-area-inset-right); }
    a { flex-direction: row; justify-content: center; gap: 7px; padding: 7px 0; font-size: 12px; }
    a.on::before { display: none; }
  }
</style>
