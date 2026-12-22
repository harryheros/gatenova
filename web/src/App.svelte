<script lang="ts">
  import { app, checkAuth, clearSession, refreshState, refreshStatus } from './lib/store.svelte'
  import { setUnauthorizedHandler } from './lib/api'
  import Sidebar from './components/Sidebar.svelte'
  import Topbar from './components/Topbar.svelte'
  import Toast from './components/Toast.svelte'
  import ConfirmDialog from './components/ConfirmDialog.svelte'
  import AskDialog from './components/AskDialog.svelte'
  import MobileNav from './components/MobileNav.svelte'
  import Auth from './pages/Auth.svelte'
  import Wizard from './pages/Wizard.svelte'
  import Dashboard from './pages/Dashboard.svelte'
  import Wan from './pages/Wan.svelte'
  import Lan from './pages/Lan.svelte'
  import Rules from './pages/Rules.svelte'
  import Forwards from './pages/Forwards.svelte'
  import Aliases from './pages/Aliases.svelte'
  import Exposure from './pages/Exposure.svelte'
  import Dhcp from './pages/Dhcp.svelte'
  import Dns from './pages/Dns.svelte'
  import Qos from './pages/Qos.svelte'
  import Gateways from './pages/Gateways.svelte'
  import Devices from './pages/Devices.svelte'
  import FirewallLog from './pages/FirewallLog.svelte'
  import Events from './pages/Events.svelte'
  import Diagnostics from './pages/Diagnostics.svelte'
  import SysGeneral from './pages/SysGeneral.svelte'
  import SysAdmin from './pages/SysAdmin.svelte'
  import HighAvailability from './pages/HighAvailability.svelte'
  import History from './pages/History.svelte'
  import Backup from './pages/Backup.svelte'
  import Update from './pages/Update.svelte'
  import WireGuard from './pages/WireGuard.svelte'
  import PolicyRoutes from './pages/PolicyRoutes.svelte'
  import Routes from './pages/Routes.svelte'
  import Ddns from './pages/Ddns.svelte'
  import Upnp from './pages/Upnp.svelte'
  import Iptv from './pages/Iptv.svelte'
  import Notify from './pages/Notify.svelte'
  import ThreatFeeds from './pages/ThreatFeeds.svelte'
  import Countries from './pages/Countries.svelte'

  const routes: Record<string, any> = {
    '/': Dashboard,
    '/interfaces/wan': Wan, '/interfaces/lan': Lan, '/interfaces/iptv': Iptv,
    '/firewall/rules': Rules, '/firewall/forward': Forwards, '/firewall/aliases': Aliases, '/firewall/threats': ThreatFeeds, '/firewall/countries': Countries, '/firewall/exposure': Exposure,
    '/services/dhcp': Dhcp, '/services/dns': Dns, '/services/qos': Qos,
    '/vpn/wireguard': WireGuard,
    '/routing/gateways': Gateways, '/routing/policy': PolicyRoutes, '/routing/static': Routes,
    '/services/ddns': Ddns, '/services/upnp': Upnp, '/system/notify': Notify,
    '/status/devices': Devices, '/status/log': FirewallLog, '/status/events': Events,
    '/diagnostics': Diagnostics,
    '/system/general': SysGeneral, '/system/admin': SysAdmin, '/system/ha': HighAvailability, '/system/history': History, '/system/backup': Backup, '/system/update': Update,
  }
  const Page = $derived(routes[app.route] ?? Dashboard)

  // Session ended (timeout, sign-out elsewhere, or a console password reset):
  // clear sensitive config from memory and check whether setup is required.
  setUnauthorizedHandler(() => {
    if (!app.auth.authenticated) return
    clearSession()
    checkAuth()
  })
  checkAuth()

  $effect(() => {
    if (!app.auth.authenticated) return
    refreshState().catch(() => {})
    refreshStatus()
    // Keep the pending/confirm state fresh (e.g. after a rollback), pausing when hidden.
    const t = setInterval(() => { if (!document.hidden) refreshState().catch(() => {}) }, 5000)
    // The health in the sidebar and the bell, on every page (the dashboard asks more often).
    const h = setInterval(() => { if (!document.hidden) refreshStatus() }, 10000)
    const onVis = () => { if (!document.hidden) { refreshState().catch(() => {}); refreshStatus() } }
    document.addEventListener('visibilitychange', onVis)
    return () => { clearInterval(t); clearInterval(h); document.removeEventListener('visibilitychange', onVis) }
  })
</script>

{#if !app.auth.checked}
  <div class="splash"><span class="spin" aria-label="Loading"></span></div>
{:else if !app.auth.authenticated}
  <Auth />
{:else}
  <Sidebar />
  <main class="main">
    <Topbar />
    {#if app.rs}
      {#key app.route}<Page />{/key}
    {:else}
      <div class="splash"><span class="spin" aria-label="Loading"></span></div>
    {/if}
  </main>
  <MobileNav />
  <ConfirmDialog />
  {#if app.wizard && app.rs}<Wizard />{/if}
{/if}
<AskDialog />
<Toast />

<style>
  .main { margin-left: var(--side-w); min-height: 100vh; }
  .splash { min-height: 60vh; display: grid; place-items: center; }
  .spin { width: 22px; height: 22px; border-radius: 50%; border: 2px solid var(--border-2); border-top-color: var(--accent); opacity: 0; animation: spin-show .2s .25s forwards, spin .7s linear infinite; }
  @keyframes spin-show { to { opacity: 1; } }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spin { animation: spin-show .2s .25s forwards; } }
  @media (max-width: 1000px) { .main { margin-left: 0; } }
  @media (min-width: 1001px) { :global(html[data-layout='top']) .main { margin-left: 0; } }
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) { .main { padding-bottom: calc(84px + env(safe-area-inset-bottom)); } }
  @media (max-height: 520px) and (max-width: 1000px) { .main { padding-bottom: calc(60px + env(safe-area-inset-bottom)); } .main :global(.page) { padding-left: max(12px, env(safe-area-inset-left)); padding-right: max(12px, env(safe-area-inset-right)); } }
</style>
