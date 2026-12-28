// SPDX-License-Identifier: MIT
// Cubicle Browser Bridge MV3 Service Worker.
// Connects outbound to omarchy-browserd on 127.0.0.1 using staged 0600 runtime-config.json
// or chrome.storage.local, enforcing INV-BB-01..INV-BB-10 inside AgentAuth Chrome.

import { PINNED_EXTENSION_ID, isAllowedHttpOrigin, isMailBlockedUrl } from './airgap.js';
import { buildCompactAxSnapshot } from './ax-snapshot.js';
import { BridgeWsClient } from './bridge-client.js';
import { classifyAction, detectHandoffWall } from './classifier.js';
import { TabLeaseManager } from './lease-manager.js';

const leaseManager = new TabLeaseManager(globalThis.chrome);
let bridgeState = { connected: false, error: 'not_configured' };
const handoffTabs = new Set(); // leaseIds currently awaiting human login

async function loadRuntimeConfig() {
  try {
    const url = chrome.runtime.getURL('runtime-config.json');
    const resp = await fetch(url, { cache: 'no-store' });
    if (resp.ok) {
      const cfg = await resp.json();
      if (cfg?.ws_url && cfg?.token) return cfg;
    }
  } catch {
    // Fall back to chrome.storage.local if runtime-config.json is not staged.
  }
  const stored = await chrome.storage.local.get(['ws_url', 'token']);
  if (stored?.ws_url && stored?.token) return stored;
  return null;
}

async function handleBrokerRpc(method, params) {
  if (method === 'lease.acquire') {
    return await leaseManager.acquire(params);
  }
  if (method === 'lease.release') {
    handoffTabs.delete(params.lease_id);
    return await leaseManager.release(params.lease_id, { closeTabs: Boolean(params.close_tabs) });
  }
  if (method === 'lease.release_all') {
    handoffTabs.clear();
    return await leaseManager.releaseAll({ closeTabs: false });
  }
  if (method === 'handoff.focus') {
    return await leaseManager.focusLeaseTab(params.lease_id);
  }

  if (method === 'page.navigate') {
    const url = String(params.url || '');
    if (isMailBlockedUrl(url)) throw new Error('gmail_protocol_boundary');
    if (!isAllowedHttpOrigin(url)) throw new Error('origin_not_allowed');
    await leaseManager.sendDebuggerCommand(params.lease_id, 'Page.enable');
    await leaseManager.sendDebuggerCommand(params.lease_id, 'Page.navigate', { url });
    const lease = leaseManager.requireOwnedLease(params.lease_id);
    const tab = await chrome.tabs.get(lease.tabId);
    const finalUrl = tab?.url || url;
    if (isMailBlockedUrl(finalUrl)) throw new Error('gmail_protocol_boundary');
    if (!isAllowedHttpOrigin(finalUrl)) throw new Error('origin_not_allowed');
    lease.origin = new URL(finalUrl).origin;
    lease.refs = {};
    const signals = { title: tab?.title || '' };
    const wall = detectHandoffWall(finalUrl, signals);
    if (wall.requires_handoff) handoffTabs.add(params.lease_id);
    return { url: finalUrl, title: tab?.title || '', page_signals: signals };
  }

  if (method === 'page.snapshot') {
    const lease = leaseManager.requireOwnedLease(params.lease_id);
    const tabBefore = await chrome.tabs.get(lease.tabId);
    const liveUrlBefore = tabBefore?.url || '';
    if (isMailBlockedUrl(liveUrlBefore)) throw new Error('gmail_protocol_boundary');
    if (!isAllowedHttpOrigin(liveUrlBefore)) throw new Error('origin_not_allowed');
    lease.origin = new URL(liveUrlBefore).origin;
    await leaseManager.sendDebuggerCommand(params.lease_id, 'Accessibility.enable');
    const ax = await leaseManager.sendDebuggerCommand(params.lease_id, 'Accessibility.getFullAXTree');
    const built = buildCompactAxSnapshot(ax?.nodes || [], { interactiveOnly: params.interactive_only !== false });
    lease.refs = built.refs;
    const tab = await chrome.tabs.get(lease.tabId);
    const liveUrl = tab?.url || liveUrlBefore;
    if (isMailBlockedUrl(liveUrl)) throw new Error('gmail_protocol_boundary');
    if (!isAllowedHttpOrigin(liveUrl)) throw new Error('origin_not_allowed');
    lease.origin = new URL(liveUrl).origin;
    const signals = { title: tab?.title || '' };
    return {
      url: liveUrl,
      title: tab?.title || '',
      snapshot_text: built.snapshot_text,
      ref_count: built.ref_count,
      refs: built.refs,
      page_signals: signals,
    };
  }

  if (method === 'page.act') {
    const lease = leaseManager.requireOwnedLease(params.lease_id);
    const tab = await chrome.tabs.get(lease.tabId);
    const liveUrl = tab?.url || '';
    if (isMailBlockedUrl(liveUrl)) throw new Error('gmail_protocol_boundary');
    if (!isAllowedHttpOrigin(liveUrl)) throw new Error('origin_not_allowed');
    lease.origin = new URL(liveUrl).origin;

    const refEntry = params.ref ? lease.refs[params.ref] : null;
    if (params.ref && !refEntry) {
      throw new Error('unknown_snapshot_ref');
    }
    const action = String(params.action || '').toLowerCase();
    const keyVal = params.key ?? params.target?.key ?? '';
    const target = {
      ...(refEntry || params.target || {}),
      ...(keyVal ? { key: keyVal } : {}),
    };

    // C1 defense-in-depth: verify approved target matches the live DOM ref before executing.
    if (params.exception_approved && refEntry && params.target) {
      const norm = (v) => String(v || '').trim().toLowerCase();
      if (
        norm(refEntry.role) !== norm(params.target.role) ||
        norm(refEntry.name) !== norm(params.target.name) ||
        norm(refEntry.aria_label) !== norm(params.target.aria_label ?? params.target.ariaLabel) ||
        norm(refEntry.test_id) !== norm(params.target.test_id ?? params.target.testId)
      ) {
        throw new Error('exception_target_mismatch');
      }
    }

    const cls = classifyAction(liveUrl, action, target);
    if (cls.decision === 'hard_block') {
      throw new Error(cls.category);
    }
    if (cls.decision === 'require_exception_gate' && !params.exception_approved) {
      throw new Error(`exception_gate_required:${cls.category}`);
    }

    if (action === 'fill') {
      if (refEntry?.backendDOMNodeId) {
        await leaseManager.sendDebuggerCommand(params.lease_id, 'DOM.focus', { backendNodeId: refEntry.backendDOMNodeId });
      }
      await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.insertText', { text: String(params.value || '') });
      return { performed: true, action: 'fill' };
    }
    if (action === 'upload' || action === 'upload_media') {
      if (!refEntry?.backendDOMNodeId) throw new Error('missing_file_input_ref');
      const files = Array.isArray(params.files) ? params.files : [];
      await leaseManager.sendDebuggerCommand(params.lease_id, 'DOM.setFileInputFiles', {
        backendNodeId: refEntry.backendDOMNodeId,
        files,
      });
      return { performed: true, action: 'upload_media', file_count: files.length };
    }
    if (action === 'click') {
      if (refEntry?.backendDOMNodeId) {
        const box = await leaseManager.sendDebuggerCommand(params.lease_id, 'DOM.getBoxModel', {
          backendNodeId: refEntry.backendDOMNodeId,
        });
        const q = box?.model?.content;
        if (Array.isArray(q) && q.length >= 8) {
          const x = (q[0] + q[2] + q[4] + q[6]) / 4;
          const y = (q[1] + q[3] + q[5] + q[7]) / 4;
          await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
          await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
        }
      }
      return { performed: true, action: 'click' };
    }
    if (action === 'scroll') {
      await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.dispatchMouseEvent', {
        type: 'mouseWheel',
        x: 100,
        y: 100,
        deltaX: 0,
        deltaY: Number(params.delta_y || 400),
      });
      return { performed: true, action: 'scroll' };
    }
    if (action === 'press') {
      const key = String(target.key || 'Tab');
      const isConfirm = ['enter', 'return', 'numpadenter', 'space', ' '].includes(key.trim().toLowerCase());
      if (isConfirm && !refEntry?.backendDOMNodeId) {
        throw new Error('confirm_key_requires_ref');
      }
      if (refEntry?.backendDOMNodeId) {
        await leaseManager.sendDebuggerCommand(params.lease_id, 'DOM.focus', { backendNodeId: refEntry.backendDOMNodeId });
      }
      await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.dispatchKeyEvent', { type: 'keyDown', key });
      await leaseManager.sendDebuggerCommand(params.lease_id, 'Input.dispatchKeyEvent', { type: 'keyUp', key });
      return { performed: true, action: 'press' };
    }
    throw new Error(`unsupported_action:${action}`);
  }

  throw new Error(`unknown_bridge_method:${method}`);
}

const bridgeClient = new BridgeWsClient({
  extensionId: chrome.runtime?.id || PINNED_EXTENSION_ID,
  getExtensions: () => chrome.management.getAll(),
  onRequest: handleBrokerRpc,
  onStateChange: (st) => {
    bridgeState = st;
  },
});

async function ensureConnected() {
  if (bridgeClient.connected) return;
  const cfg = await loadRuntimeConfig();
  if (!cfg) {
    bridgeState = { connected: false, error: 'runtime_config_missing' };
    return;
  }
  try {
    await bridgeClient.connect(cfg);
  } catch (err) {
    bridgeState = { connected: false, error: String(err?.message || err) };
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab?.url) return;
  const lease = leaseManager.getLeaseByTabId(tabId);
  if (!lease) return;
  if (handoffTabs.has(lease.leaseId)) {
    const wall = detectHandoffWall(tab.url, { title: tab.title || '' });
    if (!wall.requires_handoff && isAllowedHttpOrigin(tab.url)) {
      handoffTabs.delete(lease.leaseId);
      const nextOrigin = new URL(tab.url).origin;
      lease.origin = nextOrigin;
      bridgeClient.sendEvent('bridge.handoff_completed', { lease_id: lease.leaseId, origin: nextOrigin });
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  const lease = leaseManager.getLeaseByTabId(tabId);
  if (!lease) return;
  handoffTabs.delete(lease.leaseId);
  void leaseManager.release(lease.leaseId, { closeTabs: false });
  bridgeClient.sendEvent('bridge.tab_closed', { lease_id: lease.leaseId });
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === 'popup.status') {
    sendResponse({
      extension_id: chrome.runtime.id,
      pinned_extension_id: PINNED_EXTENSION_ID,
      bridge: bridgeState,
      leases: leaseManager.listLeases(),
    });
    return true;
  }
  if (msg?.type === 'popup.detach_all') {
    leaseManager.releaseAll({ closeTabs: false }).then((r) => {
      bridgeClient.disconnect();
      sendResponse({ ok: true, ...r });
    });
    return true;
  }
  if (msg?.type === 'popup.reconnect') {
    ensureConnected().then(() => sendResponse({ ok: bridgeClient.connected, bridge: bridgeState }));
    return true;
  }
  return false;
});

chrome.alarms.create('cubicle-bridge-keepalive', { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'cubicle-bridge-keepalive') {
    void ensureConnected();
  }
});

void ensureConnected();
