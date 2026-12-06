import { useEffect, useRef, useState } from "react";
import Guacamole from "guacamole-common-js";
import { api, type VM } from "../api";
import { Alert, Icon } from "../components/ui";

export function DesktopView({ vm, recordingEnabled, close }: {
  vm: VM; recordingEnabled: boolean; close: () => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const sendSecureAttention = useRef(() => {});
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState("Connecting");
  const [error, setError] = useState("");
  useEffect(() => {
    const host = container.current!;
    let disposed = false;
    let connected = false;
    const tunnel = new Guacamole.WebSocketTunnel("/ws/desktop");
    const client = new Guacamole.Client(tunnel);
    const display = client.getDisplay();
    const element = display.getElement();
    element.tabIndex = 0;
    element.setAttribute("aria-label", "Windows remote desktop. Click to use keyboard and mouse.");
    host.replaceChildren(element);
    const keyboard = new Guacamole.Keyboard(element);
    keyboard.onkeydown = (keysym) => { client.sendKeyEvent(1, keysym); return false; };
    keyboard.onkeyup = (keysym) => client.sendKeyEvent(0, keysym);
    const release = () => keyboard.reset();
    element.addEventListener("blur", release);
    window.addEventListener("blur", release);
    const mouse = new Guacamole.Mouse(element);
    mouse.onEach(["mousedown", "mousemove", "mouseup"], (event) => {
      if (!connected) return;
      if (event.state.left || event.state.middle || event.state.right) element.focus();
      client.sendMouseState(event.state, true);
    });
    const fit = () => {
      if (display.getWidth()) display.scale(Math.min(1, host.clientWidth / display.getWidth()));
    };
    display.onresize = fit;
    const observer = new ResizeObserver(fit);
    observer.observe(host);
    const failed = (failure: { message: string }) => {
      if (disposed) return;
      setError(failure.message || "Remote desktop connection failed.");
      setStatus("Connection failed");
    };
    client.onerror = failed;
    tunnel.onerror = failed;
    tunnel.onstatechange = (state) => {
      if (disposed || state !== 2) return;
      connected = false;
      keyboard.reset();
      setStatus((current) => current === "Connection failed" ? current : "Disconnected");
    };
    client.onstatechange = (state) => {
      if (disposed) return;
      connected = state === 3;
      if (connected) { setStatus("Connected"); element.focus(); fit(); }
      if (state === 5) setStatus((current) => current === "Connection failed" ? current : "Disconnected");
    };
    sendSecureAttention.current = () => {
      if (!connected) return;
      // Send Ctrl+Alt+Delete to the remote OS instead of the local browser.
      [0xffe3, 0xffe9, 0xffff].forEach((key) => client.sendKeyEvent(1, key));
      [0xffff, 0xffe9, 0xffe3].forEach((key) => client.sendKeyEvent(0, key));
      element.focus();
    };
    api<{ ticket: string }>("/desktop/tickets", { method: "POST", body: JSON.stringify({ vm_id: vm.id }) })
      .then(({ ticket }) => { if (!disposed) client.connect("ticket=" + encodeURIComponent(ticket)); })
      .catch((failure: Error) => { if (!disposed) { setError(failure.message); setStatus("Connection failed"); } });
    return () => {
      disposed = true;
      keyboard.reset();
      keyboard.onkeydown = null; keyboard.onkeyup = null;
      window.removeEventListener("blur", release);
      observer.disconnect();
      client.disconnect();
      sendSecureAttention.current = () => {};
      host.replaceChildren();
    };
  }, [vm.id, attempt]);
  return <section className="terminal-panel desktop-panel" aria-label="Windows remote desktop session">
    <div className="terminal-bar">
      <span><Icon name="desktop" size={17} /> {vm.username}@{vm.hostname} <span className="desktop-protocol">RDP</span></span>
      <span>
        {recordingEnabled && status === "Connected" && <span className="recording-badge"><span />REC</span>}
        {status}
        <button disabled={status !== "Connected"} onClick={() => sendSecureAttention.current()}>Ctrl + Alt + Delete</button>
        {status !== "Connected" && status !== "Connecting" && <button onClick={() => { setStatus("Connecting"); setError(""); setAttempt((value) => value + 1); }}><Icon name="refresh" size={14} />Reconnect</button>}
        <button onClick={close}>End session <Icon name="close" size={14} /></button>
      </span>
    </div>
    <Alert>{error}</Alert>
    <div ref={container} className="desktop-screen" />
    <p className="terminal-note">Click the desktop to control Windows. Clipboard and file transfer are disabled. Ending the connection disconnects RDP; use Windows Sign out to end the OS login session.</p>
  </section>;
}
