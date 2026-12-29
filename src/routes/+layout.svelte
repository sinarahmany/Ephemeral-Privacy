<script lang="ts">
  import "../app.css";
  let { children } = $props();

  function handleContextMenu(event: MouseEvent) {
    const target = event.target as HTMLElement | null;
    if (
      target &&
      target.closest("input, textarea, [contenteditable='true'], .select-text, .select-all")
    ) {
      return;
    }
    event.preventDefault();
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div
  oncontextmenu={handleContextMenu}
  class="h-screen w-screen flex bg-[#050709] text-zinc-100 antialiased overflow-hidden select-none"
>
  {@render children()}
</div>
