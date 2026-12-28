// SPDX-License-Identifier: MIT
async function refresh() {
  const statusEl = document.getElementById('status');
  const leasesEl = document.getElementById('leases');
  const res = await chrome.runtime.sendMessage({ type: 'popup.status' });
  const state = res?.bridge?.connected ? 'CONNECTED' : `DISCONNECTED (${res?.bridge?.error || 'idle'})`;
  statusEl.textContent = `State: ${state} | Ext: ${res?.extension_id || 'unknown'}`;
  const leases = res?.leases || [];
  if (!leases.length) {
    leasesEl.textContent = 'No active tab leases.';
    return;
  }
  leasesEl.textContent = leases
    .map((l) => `[${l.color}] ${l.session_id} -> ${l.origin} (tab ${l.tab_id})`)
    .join('\n');
}

document.getElementById('reconnect').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'popup.reconnect' });
  await refresh();
});

document.getElementById('detach').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'popup.detach_all' });
  await refresh();
});

void refresh();
