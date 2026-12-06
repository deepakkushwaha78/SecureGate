declare module "guacamole-common-js" {
  type Status = { code: number; message: string };
  type MouseState = { x: number; y: number; left: boolean; middle: boolean; right: boolean; up: boolean; down: boolean };
  class Tunnel {
    oninstruction: ((opcode: string, args: string[]) => void) | null;
    onerror: ((status: Status) => void) | null;
    onstatechange: ((state: number) => void) | null;
    state: number;
    connect(data?: string): void;
    disconnect(): void;
    setState(state: number): void;
    sendMessage(...elements: (string | number)[]): void;
  }
  class WebSocketTunnel extends Tunnel { constructor(url: string); }
  class Display {
    onresize: (() => void) | null;
    getElement(): HTMLDivElement;
    getWidth(): number;
    getHeight(): number;
    scale(scale: number): void;
    flush(callback: () => void): void;
  }
  class Client {
    constructor(tunnel: Tunnel);
    onerror: ((status: Status) => void) | null;
    onstatechange: ((state: number) => void) | null;
    getDisplay(): Display;
    connect(data?: string): void;
    disconnect(): void;
    sendSize(width: number, height: number): void;
    sendKeyEvent(pressed: number, keysym: number): void;
    sendMouseState(state: MouseState, applyDisplayScale?: boolean): void;
  }
  class Mouse {
    constructor(element: Element);
    onEach(types: string[], listener: (event: { state: MouseState }) => void): void;
  }
  class Keyboard {
    constructor(element: Element);
    onkeydown: ((keysym: number) => boolean) | null;
    onkeyup: ((keysym: number) => void) | null;
    reset(): void;
  }
  class Parser {
    oninstruction: ((opcode: string, args: string[]) => void) | null;
    receive(text: string): void;
  }
  const Guacamole: { Tunnel: typeof Tunnel; WebSocketTunnel: typeof WebSocketTunnel; Client: typeof Client;
    Mouse: typeof Mouse; Keyboard: typeof Keyboard; Parser: typeof Parser };
  export default Guacamole;
}
