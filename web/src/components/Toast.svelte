<script lang="ts">
  import { app, dismissToast, pauseToast, resumeToast } from '../lib/store.svelte'
  import Icon from './Icon.svelte'
</script>

{#if app.toast}
  {#key app.toast.id}
    <div class="toast {app.toast.kind}" role={app.toast.kind === 'err' ? 'alert' : 'status'} onmouseenter={pauseToast} onmouseleave={resumeToast}>
      <Icon name={app.toast.kind === 'ok' ? 'check' : app.toast.kind === 'err' ? 'alert' : 'info'} size={17} />
      <span>{app.toast.text}</span>
      <button type="button" class="x" aria-label="Dismiss notification" onclick={dismissToast}><Icon name="x" size={14} /></button>
    </div>
  {/key}
{/if}

<style>
  .toast { position: fixed; bottom: 22px; left: 50%; transform: translateX(-50%); z-index: 60; display: flex; align-items: center; gap: 10px;
    padding: 11px 12px 11px 16px; border-radius: 11px; background: var(--card); border: 1px solid var(--border-2); box-shadow: var(--shadow-lg);
    font-size: 13.5px; max-width: calc(100vw - 32px); animation: up .16s ease-out; }
  .ok :global(svg) { color: var(--green-text); }
  .err { border-color: var(--red); }
  .err :global(svg) { color: var(--red-text); }
  .info :global(svg) { color: var(--accent-text); }
  .x { display: inline-grid; place-items: center; width: 24px; height: 24px; border: 0; background: none; border-radius: 6px; color: var(--dim); cursor: pointer; flex: none; margin-left: 2px; }
  .x:hover { background: var(--card-2); color: var(--text); }
  .x :global(svg) { color: inherit; }
  @keyframes up { from { transform: translate(-50%, 8px); opacity: 0 } }
  @media (prefers-reduced-motion: reduce) { .toast { animation: none; } }
  /* Phones: modal buttons and the tab bar live at the bottom. */
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) { .toast { bottom: auto; top: calc(12px + env(safe-area-inset-top)); } }
</style>
