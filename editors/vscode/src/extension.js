"use strict";

/**
 * OmniExecutor VS Code / Cursor / Windsurf Thin-Client Extension (v18.0.0).
 *
 * Connects over loopback WebSocket JSON-RPC 2.0 to `omni app-server`
 * (`src/am_ua/runtime/app_server.py`) providing session controls, live event
 * streaming, inline diff Approve/Reject buttons, and `/spec`, `/worktree`, `/eval` commands.
 */

let vscode;
try {
  vscode = require("vscode");
} catch (_err) {
  vscode = null;
}

class OmniAppServerClient {
  constructor(url, token) {
    this.url = url || "ws://127.0.0.1:8777/ws";
    this.token = token || "";
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = [];
    this.ws = null;
  }

  buildConnectUrl() {
    if (!this.token) {
      return this.url;
    }
    const sep = this.url.includes("?") ? "&" : "?";
    return `${this.url}${sep}token=${encodeURIComponent(this.token)}`;
  }

  buildJsonRpcRequest(method, params) {
    const id = this.nextId++;
    return {
      jsonrpc: "2.0",
      id,
      method,
      params: params || {},
    };
  }

  onEvent(handler) {
    this.listeners.push(handler);
  }

  handleIncomingMessage(raw) {
    let msg;
    try {
      msg = typeof raw === "string" ? JSON.parse(raw) : raw;
    } catch (_err) {
      return;
    }
    if (msg && msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) {
        reject(new Error(msg.error.message || "JSON-RPC error"));
      } else {
        resolve(msg.result);
      }
      return;
    }
    if (msg && msg.method === "omni/event") {
      for (const fn of this.listeners) {
        fn(msg.params || {});
      }
    }
  }

  async connect(WebSocketCtor) {
    const WS = WebSocketCtor || globalThis.WebSocket;
    if (!WS) {
      throw new Error("WebSocket implementation unavailable in current runtime");
    }
    const target = this.buildConnectUrl();
    return new Promise((resolve, reject) => {
      const sock = new WS(target);
      this.ws = sock;
      sock.onopen = async () => {
        try {
          const init = await this.call("initialize", { client: "omni-executor-vscode" });
          resolve(init);
        } catch (err) {
          reject(err);
        }
      };
      sock.onerror = (err) => reject(err);
      sock.onmessage = (ev) => this.handleIncomingMessage(ev.data);
    });
  }

  call(method, params) {
    if (!this.ws || this.ws.readyState !== 1) {
      return Promise.reject(new Error("Not connected to omni app-server"));
    }
    const req = this.buildJsonRpcRequest(method, params);
    return new Promise((resolve, reject) => {
      this.pending.set(req.id, { resolve, reject });
      this.ws.send(JSON.stringify(req));
    });
  }
}

function renderSidebarHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>OmniExecutor Session</title>
  <style>
    body { font-family: var(--vscode-font-family, sans-serif); padding: 12px; color: var(--vscode-foreground); }
    button { margin: 4px 6px 4px 0; padding: 6px 10px; cursor: pointer; }
    #log { white-space: pre-wrap; font-family: monospace; font-size: 12px; margin-top: 10px; }
  </style>
</head>
<body>
  <h3>OmniExecutor Control Plane</h3>
  <div>
    <button onclick="sendCmd('omni.connect')">Connect</button>
    <button onclick="sendCmd('omni.spec')">/spec</button>
    <button onclick="sendCmd('omni.worktree')">/worktree</button>
    <button onclick="sendCmd('omni.eval')">/eval</button>
  </div>
  <div>
    <button onclick="sendCmd('omni.approveDiff')">Approve Diff</button>
    <button onclick="sendCmd('omni.rejectDiff')">Reject Diff</button>
  </div>
  <div id="log">Ready. Start local server via: omni app-server --port 8777</div>
  <script>
    const api = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
    function sendCmd(command) { if (api) { api.postMessage({ command }); } }
    window.addEventListener("message", (ev) => {
      const el = document.getElementById("log");
      if (el) { el.textContent += "\\n" + JSON.stringify(ev.data); }
    });
  </script>
</body>
</html>`;
}

function activate(context) {
  if (!vscode) {
    return;
  }
  const cfg = vscode.workspace.getConfiguration("omni");
  const client = new OmniAppServerClient(cfg.get("appServerUrl"), cfg.get("token"));
  let latestApprovalId = "";

  const provider = {
    resolveWebviewView(webviewView) {
      webviewView.webview.options = { enableScripts: true };
      webviewView.webview.html = renderSidebarHtml();
      webviewView.webview.onDidReceiveMessage((msg) => {
        if (msg && msg.command) {
          vscode.commands.executeCommand(msg.command);
        }
      });
      client.onEvent((ev) => {
        if (ev.event === "approval.requested" && ev.approval_id) {
          latestApprovalId = ev.approval_id;
        }
        webviewView.webview.postMessage(ev);
      });
    },
  };

  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider("omniSessionView", provider),
    vscode.commands.registerCommand("omni.connect", async () => {
      try {
        const res = await client.connect();
        vscode.window.showInformationMessage(`Connected to ${res.serverInfo.name} v${res.serverInfo.version}`);
      } catch (err) {
        vscode.window.showErrorMessage(`OmniExecutor connect failed: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand("omni.spec", async () => {
      const res = await client.call("spec/list", {});
      vscode.window.showInformationMessage(`Specs found: ${(res.specs || []).length}`);
    }),
    vscode.commands.registerCommand("omni.worktree", async () => {
      const res = await client.call("session/create", { objective: "IDE worktree session", workflow: "react" });
      vscode.window.showInformationMessage(`Created session: ${res.session_id}`);
    }),
    vscode.commands.registerCommand("omni.eval", async () => {
      const res = await client.call("sandbox/probe", {});
      vscode.window.showInformationMessage(`Sandbox backend: ${res.backend}`);
    }),
    vscode.commands.registerCommand("omni.approveDiff", async () => {
      if (latestApprovalId) {
        await client.call("approval/respond", { approval_id: latestApprovalId, decision: "approve" });
      }
    }),
    vscode.commands.registerCommand("omni.rejectDiff", async () => {
      if (latestApprovalId) {
        await client.call("approval/respond", { approval_id: latestApprovalId, decision: "reject" });
      }
    })
  );
}

function deactivate() {}

module.exports = {
  OmniAppServerClient,
  renderSidebarHtml,
  activate,
  deactivate,
};
