// SPDX-License-Identifier: MIT
// Per-agent colored Chrome tab-group lease manager (INV-BB-05 & INV-BB-08).
// chrome.debugger is attached STRICTLY to tabs owned by an active lease.

import { isAllowedHttpOrigin, isMailBlockedUrl } from './airgap.js';

const VALID_COLORS = new Set(['blue', 'green', 'purple', 'orange', 'cyan', 'pink', 'red', 'yellow', 'grey']);

export class TabLeaseManager {
  constructor(chromeApi) {
    this.chrome = chromeApi;
    this.leases = new Map(); // leaseId -> { leaseId, sessionId, tabId, groupId, color, origin, refs, debuggerAttached }
    this.tabToLease = new Map(); // tabId -> leaseId
  }

  getLease(leaseId) {
    return this.leases.get(leaseId) || null;
  }

  getLeaseByTabId(tabId) {
    const lid = this.tabToLease.get(tabId);
    return lid ? this.leases.get(lid) || null : null;
  }

  listLeases() {
    return Array.from(this.leases.values()).map((l) => ({
      lease_id: l.leaseId,
      session_id: l.sessionId,
      tab_id: l.tabId,
      group_id: l.groupId,
      color: l.color,
      origin: l.origin,
      debugger_attached: l.debuggerAttached,
    }));
  }

  async acquire({ lease_id, session_id, color = 'blue', origin }) {
    if (!lease_id || !session_id) {
      throw new Error('invalid_lease_params');
    }
    if (isMailBlockedUrl(origin)) {
      throw new Error('gmail_protocol_boundary');
    }
    if (!isAllowedHttpOrigin(origin)) {
      throw new Error('origin_not_allowed');
    }
    if (this.leases.has(lease_id)) {
      throw new Error('lease_already_exists');
    }

    const tab = await this.chrome.tabs.create({ url: origin, active: false });
    const tabId = tab.id;
    let groupId = -1;
    if (this.chrome.tabs.group && this.chrome.tabGroups?.update) {
      groupId = await this.chrome.tabs.group({ tabIds: [tabId] });
      const safeColor = VALID_COLORS.has(color) ? color : 'blue';
      await this.chrome.tabGroups.update(groupId, {
        title: String(session_id).slice(0, 32),
        color: safeColor,
      });
    }

    await this.chrome.debugger.attach({ tabId }, '1.3');
    const lease = {
      leaseId: lease_id,
      sessionId: session_id,
      tabId,
      groupId,
      color: VALID_COLORS.has(color) ? color : 'blue',
      origin,
      refs: {},
      debuggerAttached: true,
    };
    this.leases.set(lease_id, lease);
    this.tabToLease.set(tabId, lease_id);
    return { tab_id: tabId, group_id: groupId };
  }

  requireOwnedLease(leaseId) {
    const lease = this.leases.get(leaseId);
    if (!lease || !lease.debuggerAttached) {
      throw new Error('lease_not_found_or_detached');
    }
    return lease;
  }

  async sendDebuggerCommand(leaseId, method, params = {}) {
    const lease = this.requireOwnedLease(leaseId);
    return await this.chrome.debugger.sendCommand({ tabId: lease.tabId }, method, params);
  }

  async release(leaseId, { closeTabs = false } = {}) {
    const lease = this.leases.get(leaseId);
    if (!lease) return { released: false };
    this.leases.delete(leaseId);
    this.tabToLease.delete(lease.tabId);
    if (lease.debuggerAttached) {
      lease.debuggerAttached = false;
      try {
        await this.chrome.debugger.detach({ tabId: lease.tabId });
      } catch {
        // Tab may already be closed.
      }
    }
    if (closeTabs && this.chrome.tabs?.remove) {
      try {
        await this.chrome.tabs.remove(lease.tabId);
      } catch {
        // Ignore already-closed tab.
      }
    }
    return { released: true, tab_id: lease.tabId };
  }

  async releaseAll({ closeTabs = false } = {}) {
    const ids = Array.from(this.leases.keys());
    for (const lid of ids) {
      await this.release(lid, { closeTabs });
    }
    return { released_count: ids.length };
  }

  async focusLeaseTab(leaseId) {
    const lease = this.requireOwnedLease(leaseId);
    await this.chrome.tabs.update(lease.tabId, { active: true });
    return { focused: true, tab_id: lease.tabId };
  }
}
