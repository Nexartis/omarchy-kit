// SPDX-License-Identifier: MIT
// Outbound loopback WebSocket client for Cubicle Browser Bridge (zero native messaging host).

import { PINNED_EXTENSION_ID, verifyExtensionAirGap } from './airgap.js';

export class BridgeWsClient {
  constructor({
    webSocketFactory = (url) => new WebSocket(url),
    getExtensions = async () => [],
    extensionId = PINNED_EXTENSION_ID,
    onRequest,
    onStateChange = () => {},
  }) {
    this.webSocketFactory = webSocketFactory;
    this.getExtensions = getExtensions;
    this.extensionId = extensionId;
    this.onRequest = onRequest;
    this.onStateChange = onStateChange;
    this.ws = null;
    this.connected = false;
    this.lastError = '';
  }

  async connect({ ws_url, token, profile_is_default = false }) {
    if (!ws_url || !/^ws:\/\/127\.0\.0\.1:\d+\/bridge$/.test(ws_url)) {
      throw new Error('invalid_loopback_ws_url');
    }
    if (!token || !/^[0-9a-f]{64}$/.test(token)) {
      throw new Error('invalid_bearer_token');
    }
    if (profile_is_default) {
      throw new Error('default_profile_refused');
    }

    const installed = await this.getExtensions();
    const airgap = verifyExtensionAirGap(installed);
    if (!airgap.ok) {
      this.lastError = `wallet_extension_detected:${airgap.walletExtensions.join(',')}`;
      this.onStateChange({ connected: false, error: this.lastError });
      throw new Error(this.lastError);
    }

    return await new Promise((resolve, reject) => {
      const ws = this.webSocketFactory(ws_url);
      this.ws = ws;
      let settled = false;

      const fail = (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      const onOpen = () => {
        ws.send(JSON.stringify({
          type: 'bridge.hello',
          token,
          extension_id: this.extensionId,
          profile_is_default: false,
          wallet_extensions: airgap.walletExtensions,
          installed_extension_ids: airgap.installedExtensionIds,
        }));
      };

      const onMessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data));
        } catch {
          return;
        }
        if (msg.type === 'bridge.hello_ack') {
          if (msg.ok) {
            this.connected = true;
            this.lastError = '';
            this.onStateChange({ connected: true, error: '' });
            if (!settled) {
              settled = true;
              resolve({ ok: true, extension_id: msg.extension_id });
            }
          } else {
            fail(new Error('hello_rejected'));
          }
          return;
        }

        if (!this.connected) return;

        if (msg.type === 'bridge.notify') {
          try {
            await this.onRequest(msg.method, msg.params || {}, { isNotification: true });
          } catch {
            // Notifications have no reply channel.
          }
          return;
        }

        if (msg.type === 'bridge.request' && msg.id) {
          try {
            const result = await this.onRequest(msg.method, msg.params || {}, { isNotification: false });
            ws.send(JSON.stringify({ type: 'bridge.response', id: msg.id, ok: true, result: result || {} }));
          } catch (err) {
            ws.send(JSON.stringify({
              type: 'bridge.response',
              id: msg.id,
              ok: false,
              error: { code: String(err?.code || err?.message || 'bridge_error'), message: String(err?.message || 'Bridge error') },
            }));
          }
        }
      };

      const onClose = (ev) => {
        const wasConnected = this.connected;
        this.connected = false;
        this.lastError = `closed:${ev?.code ?? 1000}`;
        this.onStateChange({ connected: false, error: this.lastError });
        if (!wasConnected) {
          fail(new Error(this.lastError));
        }
      };

      const onError = () => {
        fail(new Error('ws_connection_error'));
      };

      if (typeof ws.addEventListener === 'function') {
        ws.addEventListener('open', onOpen);
        ws.addEventListener('message', onMessage);
        ws.addEventListener('close', onClose);
        ws.addEventListener('error', onError);
      } else {
        ws.onopen = onOpen;
        ws.onmessage = onMessage;
        ws.onclose = onClose;
        ws.onerror = onError;
      }
    });
  }

  sendEvent(eventName, payload = {}) {
    if (!this.connected || !this.ws) return false;
    this.ws.send(JSON.stringify({ type: 'bridge.event', event: eventName, payload }));
    return true;
  }

  disconnect() {
    this.connected = false;
    if (this.ws) {
      try {
        this.ws.close(1000, 'operator_disconnect');
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.onStateChange({ connected: false, error: 'disconnected' });
  }
}
