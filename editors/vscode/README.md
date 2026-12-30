# OmniExecutor Thin-Client IDE Extension (VS Code / Cursor / Windsurf)

Lightweight WebSocket JSON-RPC 2.0 thin client connecting your IDE directly to the local `omni app-server` control plane (`src/am_ua/runtime/app_server.py`).

## Quick Start

1. Start the loopback control plane in your workspace:

```bash
omni app-server --workspace . --port 8777
```

2. Copy the printed Bearer token into your editor settings (`omni.appServerUrl` and `omni.token`).
3. Open the **OmniExecutor** sidebar or run commands from the Command Palette:
   - `OmniExecutor: Connect to App-Server` (`omni.connect`)
   - `OmniExecutor: Run /spec Workflow` (`omni.spec`)
   - `OmniExecutor: Open Isolated /worktree Session` (`omni.worktree`)
   - `OmniExecutor: Run Continuous /eval` (`omni.eval`)
   - `OmniExecutor: Approve Pending Diff` (`omni.approveDiff`)
   - `OmniExecutor: Reject Pending Diff` (`omni.rejectDiff`)
