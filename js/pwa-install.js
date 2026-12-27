// Chrome / Android PWA installation helper.
let deferredInstallPrompt = null;
const installButton = document.getElementById('installAppBtn');

function isInstalledPwa() {
    return window.matchMedia?.('(display-mode: standalone)').matches
        || window.matchMedia?.('(display-mode: minimal-ui)').matches
        || navigator.standalone === true;
}

function hideInstallButton() {
    if (installButton) installButton.hidden = true;
}

if (isInstalledPwa()) {
    hideInstallButton();
}

window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    deferredInstallPrompt = event;
    if (installButton && !isInstalledPwa()) installButton.hidden = false;
});

window.addEventListener('appinstalled', () => {
    deferredInstallPrompt = null;
    hideInstallButton();
});

installButton?.addEventListener('click', async () => {
    if (isInstalledPwa()) {
        hideInstallButton();
        return;
    }

    if (!deferredInstallPrompt) {
        window.dispatchEvent(new CustomEvent('iceberg:toast', {
            detail: {
                message: 'Откройте меню Chrome ⋮ и выберите «Установить приложение» или «Добавить на главный экран».',
                type: 'info'
            }
        }));
        return;
    }

    installButton.disabled = true;
    try {
        deferredInstallPrompt.prompt();
        const choice = await deferredInstallPrompt.userChoice;
        if (choice?.outcome === 'accepted') hideInstallButton();
    } catch (error) {
        console.warn('[PWA] Не удалось открыть установку:', error);
    } finally {
        deferredInstallPrompt = null;
        installButton.disabled = false;
    }
});
