/* Copy only the selected local briefing. No network requests or automatic sharing. */
document.addEventListener('click', async (event) => {
  const button = event.target.closest('.ig-copy-brief');
  if (!button) return;
  const container = button.closest('.ig-handoff');
  const field = container?.querySelector('textarea');
  const status = container?.querySelector('.ig-copy-status');
  if (!field || !status) return;
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(field.value);
    status.textContent = button.dataset.copied;
  } catch (_) {
    field.focus();
    field.select();
    status.textContent = button.dataset.fallback;
  }
});
