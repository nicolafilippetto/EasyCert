// Copy buttons: <button data-copy="text">. Delegated so it also works for content rendered later by Blazor.
document.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy]');
    if (!button) {
        return;
    }
    try {
        await navigator.clipboard.writeText(button.getAttribute('data-copy'));
        const label = button.textContent;
        button.textContent = 'Copied';
        setTimeout(() => { button.textContent = label; }, 1500);
    } catch {
        // Clipboard not available (non-secure context): ignore.
    }
});
