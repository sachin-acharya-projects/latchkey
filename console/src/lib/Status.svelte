<script lang="ts">
  let { status }: { status: string } = $props();
  const cls: Record<string, string> = { active: 'green', disabled: 'red', locked: 'orange', invited: 'blue' };
  const label: Record<string, string> = { active: 'Active', disabled: 'Disabled', locked: 'Locked', invited: 'Invited' };
</script>

<span class="badge {cls[status] ?? ''}">{label[status] ?? status}</span>
