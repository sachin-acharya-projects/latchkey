<script lang="ts">
  let { status }: { status: string } = $props();
  const cls: Record<string, string> = { active: 'ok', disabled: 'bad', locked: 'warn', invited: 'accent' };
</script>

<span class="badge {cls[status] ?? ''}">{status}</span>
