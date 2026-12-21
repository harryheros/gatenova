<script lang="ts">
  import { nav } from '../lib/nav'
  import { app } from '../lib/store.svelte'
  import SectionIcon from './SectionIcon.svelte'
  const group = $derived(nav.find(g => g.path === app.route || g.items?.some(i => i.path === app.route)))
</script>

{#if group}
  <span aria-hidden="true"><SectionIcon name={group.icon} size={21}/></span>
{/if}

<style>
  span {display:none}
  :global(html[data-glass="on"]) span {
    display:inline-grid; place-items:center; vertical-align:middle; margin:-3px 10px 0 0;
    width:32px; height:32px; border-radius:10px; color:var(--accent-text);
    background:var(--card-2); border:1px solid var(--border); box-shadow:inset 0 1px var(--gleam);
  }
</style>
