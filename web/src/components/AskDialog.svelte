<script lang="ts">
  import { app } from '../lib/store.svelte'
  import Modal from './Modal.svelte'
  function done(v: boolean) { const d = app.dialog; app.dialog = null; d?.resolve(v) }
</script>

{#if app.dialog}
  <Modal title={app.dialog.title} onclose={() => done(false)}>
    <p class="t">{app.dialog.text}</p>
    {#snippet footer()}
      <button class="btn" onclick={() => done(false)}>Cancel</button>
      <button class="btn {app.dialog?.danger ? 'danger' : 'primary'}" onclick={() => done(true)}>{app.dialog?.ok}</button>
    {/snippet}
  </Modal>
{/if}

<style>.t { margin: 0; color: var(--muted); }</style>
