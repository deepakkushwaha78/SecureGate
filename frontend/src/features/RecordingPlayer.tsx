import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import Guacamole from "guacamole-common-js";
import "@xterm/xterm/css/xterm.css";
import { api } from "../api";
import { useResource } from "../hooks";
import { Alert, Badge, Icon, Loading, Modal } from "../components/ui";

type Event = [number, "o", string] | [number, "r", [number, number]];
type Recording = {
  protocol?: "ssh" | "rdp";
  session_id: number;
  width: number;
  height: number;
  duration: number;
  status: string;
  partial: boolean;
  events: Event[];
};
const elapsed = (value: number) =>
  `${Math.floor(value / 60)}:${Math.floor(value % 60)
    .toString()
    .padStart(2, "0")}`;

export function RecordingPlayer({
  sessionId,
  close,
}: {
  sessionId: number;
  close: () => void;
}) {
  const { data, error, loading } = useResource<Recording>(
    `/admin/recordings/${sessionId}`,
  );
  const container = useRef<HTMLDivElement>(null);
  const advance = useRef<(target: number, reset?: boolean) => Promise<void>>(
    async () => {},
  );
  const positionRef = useRef(0);
  const generation = useRef(0);
  const [position, setPosition] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [seeking, setSeeking] = useState(false);
  const [downloadError, setDownloadError] = useState("");
  useEffect(() => {
    if (!data || !container.current) return;
    if (data.protocol === "rdp") {
      const host = container.current;
      let client: InstanceType<typeof Guacamole.Client>;
      let parser: InstanceType<typeof Guacamole.Parser>;
      let index = 0;
      let queue = Promise.resolve();
      const imageStreams = new Set<string>();
      const fit = () => {
        const display = client.getDisplay();
        if (display.getWidth()) display.scale(Math.min(1, host.clientWidth / display.getWidth()));
      };
      const reset = () => {
        client?.disconnect();
        const tunnel = new Guacamole.Tunnel();
        client = new Guacamole.Client(tunnel);
        parser = new Guacamole.Parser();
        parser.oninstruction = (opcode, args) => {
          if (opcode === "img") imageStreams.add(args[0]);
          if (opcode === "end") imageStreams.delete(args[0]);
          // Recorded output only. This tunnel has no network implementation.
          if (opcode !== "disconnect") tunnel.oninstruction?.(opcode, args);
        };
        client.connect();
        tunnel.setState(1);
        client.getDisplay().onresize = fit;
        host.replaceChildren(client.getDisplay().getElement());
        index = 0;
        imageStreams.clear();
      };
      reset();
      const observer = new ResizeObserver(fit);
      observer.observe(host);
      advance.current = (target, restart = false) => {
        const version = generation.current;
        queue = queue.then(async () => {
          if (version !== generation.current) return;
          if (restart) reset();
          while (index < data.events.length && data.events[index][0] <= target) {
            if (version !== generation.current) return;
            const event = data.events[index++];
            if (event[1] === "o") {
              const bytes = Uint8Array.from(atob(event[2]), char => char.charCodeAt(0));
              parser.receive(new TextDecoder().decode(bytes));
            }
            // Yield periodically so a long seek can be cancelled.
            if (index % 100 === 0) await new Promise<void>(resolve => setTimeout(resolve, 0));
          }
          // An image header can precede its blob/end events in a later tick.
          // Waiting for that unfinished image here would prevent the next tick
          // from delivering the bytes needed to unblock the renderer.
          if (!imageStreams.size)
            await new Promise<void>(resolve => client.getDisplay().flush(resolve));
          fit();
        });
        return queue;
      };
      positionRef.current = 0; setPosition(0);
      return () => {
        generation.current++;
        advance.current = async () => {};
        observer.disconnect(); client.disconnect(); host.replaceChildren();
      };
    }
    const term = new Terminal({
      cols: data.width,
      rows: data.height,
      disableStdin: true,
      cursorBlink: false,
      fontSize: 13,
      fontFamily: "ui-monospace, monospace",
      theme: { background: "#101827", foreground: "#dce6f3" },
    });
    term.open(container.current);
    let index = 0;
    let queue = Promise.resolve();
    advance.current = (target, reset = false) => {
      const version = generation.current;
      queue = queue.then(async () => {
        if (version !== generation.current) return;
        if (reset) {
          term.reset();
          term.resize(data.width, data.height);
          index = 0;
        }
        while (index < data.events.length && data.events[index][0] <= target) {
          if (version !== generation.current) return;
          const event = data.events[index++];
          if (event[1] === "r") term.resize(event[2][0], event[2][1]);
          else {
            const bytes = Uint8Array.from(atob(event[2]), (char) =>
              char.charCodeAt(0),
            );
            await new Promise<void>((resolve) => term.write(bytes, resolve));
          }
        }
      });
      return queue;
    };
    positionRef.current = 0;
    setPosition(0);
    return () => {
      generation.current++;
      advance.current = async () => {};
      term.dispose();
    };
  }, [data]);
  useEffect(() => {
    if (!playing || !data) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const version = generation.current;
    const base = positionRef.current;
    const started = performance.now();
    const tick = async () => {
      const target = Math.min(
        data.duration,
        base + ((performance.now() - started) / 1000) * speed,
      );
      await advance.current(target);
      if (stopped || version !== generation.current) return;
      positionRef.current = target;
      setPosition(target);
      if (target >= data.duration) setPlaying(false);
      else timer = setTimeout(tick, 40);
    };
    void tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [playing, speed, data]);
  async function seek(target: number) {
    setPlaying(false);
    setSeeking(true);
    const version = ++generation.current;
    // Keep the controlled slider at the selected value while decoding. Otherwise
    // the browser restores its old value and can emit a second, stale seek.
    positionRef.current = target;
    setPosition(target);
    await advance.current(target, true);
    if (version === generation.current) {
      positionRef.current = target;
      setPosition(target);
      setSeeking(false);
    }
  }
  async function play() {
    if (data && positionRef.current >= data.duration) await seek(0);
    setPlaying((value) => !value);
  }
  async function download() {
    setDownloadError("");
    try {
      const result = await api<Recording>(
        `/admin/recordings/${sessionId}/download`,
      );
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(result)], { type: "application/json" }),
      );
      const link = document.createElement("a");
      link.href = url;
      link.download = `securegate-session-${sessionId}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      setDownloadError((error as Error).message);
    }
  }
  return (
    <Modal
      wide
      title={`Session #${sessionId} recording`}
      description={`${data?.protocol === "rdp" ? "Desktop display" : "Terminal output"} replay · viewing and exports are audited`}
      close={close}
    >
      <div className="modal-body replay-body">
        <Alert>{error || downloadError}</Alert>
        {loading && <Loading />}
        {data && (
          <>
            {data.partial && (
              <div className="notice">
                This recording is partial ({data.status}). It may not include
                the entire session.
              </div>
            )}
            <div className="replay-summary">
              <Badge>Read-only replay</Badge>
              <span>
                {data.events.length} events · {elapsed(data.duration)}
              </span>
            </div>
            <div
              className={`replay-screen ${data.protocol === "rdp" ? "desktop-replay" : ""}`}
              ref={container}
              aria-label={data.protocol === "rdp" ? "Recorded Windows desktop" : "Recorded terminal output"}
            />
            <div className="replay-controls">
              <button className="primary" onClick={play} disabled={seeking}>
                {playing ? "Pause" : "Play"}
              </button>
              <span className="replay-time">
                {elapsed(position)} / {elapsed(data.duration)}
              </span>
              <label>
                Speed
                <select
                  aria-label="Playback speed"
                  value={speed}
                  onChange={(e) => setSpeed(Number(e.target.value))}
                >
                  {[0.5, 1, 2, 4].map((value) => (
                    <option value={value} key={value}>
                      {value}×
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <input
              className="replay-seek"
              aria-label="Recording position"
              type="range"
              min={0}
              max={Math.max(0.001, data.duration)}
              step={0.1}
              value={position}
              onChange={(e) => void seek(Number(e.target.value))}
            />
            <p className="replay-note">
              Exports contain decrypted session output. Keep downloaded
              recordings private.
            </p>
          </>
        )}
      </div>
      <div className="modal-footer">
        <button onClick={close}>Close</button>
        <button disabled={!data} onClick={download}>
          <Icon name="download" size={16} />
          Download recording
        </button>
      </div>
    </Modal>
  );
}
