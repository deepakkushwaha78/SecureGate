import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, type VM } from "../api";
import { Icon } from "../components/ui";

export function TerminalView({ vm, close }: { vm: VM; close: () => void }) {
  const container = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState("Connecting");
  const [attempt, setAttempt] = useState(0);
  const [recording, setRecording] = useState(false);
  useEffect(() => {
    setRecording(false);
    let disposed = false;
    let socket: WebSocket | undefined;
    const terminal = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: "ui-monospace, monospace",
      theme: {
        background: "#101827",
        foreground: "#dce6f3",
        cursor: "#6ee7cd",
      },
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(container.current!);
    fit.fit();
    const resize = () => {
      if (!container.current?.clientWidth) return;
      fit.fit();
      if (socket?.readyState === WebSocket.OPEN)
        socket.send(
          JSON.stringify({
            type: "resize",
            cols: terminal.cols,
            rows: terminal.rows,
          }),
        );
    };
    const observer = new ResizeObserver(resize);
    observer.observe(container.current!);
    const input = terminal.onData((data) => {
      if (socket?.readyState === WebSocket.OPEN)
        socket.send(new TextEncoder().encode(data));
    });
    api<{ ticket: string }>("/terminal/tickets", {
      method: "POST",
      body: JSON.stringify({ vm_id: vm.id }),
    })
      .then(({ ticket }) => {
        if (disposed) return;
        socket = new WebSocket(
          `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws/terminal?ticket=${encodeURIComponent(ticket)}`,
        );
        socket.binaryType = "arraybuffer";
        socket.onopen = () => {
          if (disposed) {
            socket?.close();
            return;
          }
          setStatus("Connected");
          resize();
          terminal.focus();
        };
        socket.onmessage = (event) => {
          if (disposed) return;
          if (event.data instanceof ArrayBuffer)
            terminal.write(new Uint8Array(event.data));
          else {
            try {
              const message = JSON.parse(event.data);
              if (message.type === "error") setStatus(message.message);
              if (message.type === "recording") setRecording(!!message.active);
            } catch {
              setStatus("Invalid server message");
            }
          }
        };
        socket.onerror = () => {
          if (!disposed) setStatus("Connection failed");
        };
        socket.onclose = () => {
          if (!disposed) {
            setRecording(false);
            setStatus((previous) =>
              previous === "Connected" || previous === "Connecting"
                ? "Disconnected"
                : previous,
            );
          }
        };
      })
      .catch((error) => {
        if (!disposed) setStatus(error.message);
      });
    return () => {
      disposed = true;
      observer.disconnect();
      input.dispose();
      socket?.close();
      terminal.dispose();
    };
  }, [vm.id, attempt]);
  return (
    <section className="terminal-panel" aria-label="SSH terminal">
      <div className="terminal-bar">
        <span>
          <Icon name="sessions" size={16} /> {vm.username}@{vm.hostname}
        </span>
        <span>
          {recording && (
            <span className="recording-badge">
              <span />
              REC
            </span>
          )}
          {status}
          {status !== "Connected" && status !== "Connecting" && (
            <button
              onClick={() => {
                setStatus("Connecting");
                setAttempt((value) => value + 1);
              }}
            >
              <Icon name="refresh" size={14} />
              Reconnect
            </button>
          )}{" "}
          <button onClick={close}>
            End session <Icon name="close" size={14} />
          </button>
        </span>
      </div>
      <div ref={container} className="terminal" />
      <p className="terminal-note">
        Closing this terminal ends the SSH connection. To reconnect, open a new
        session.
      </p>
    </section>
  );
}
