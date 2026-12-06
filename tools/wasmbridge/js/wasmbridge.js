// The page side of wasmbridge. It moves messages between the host's WebSocket and a wasm module and gives the module
// randomness and time. It interprets nothing.
//
// The module imports nothing and exports `memory` and:
//   wb_stage(len) -> pointer   room for `len` octets that the next call reads
//   wb_out() -> pointer        where the last wb_next (or an export of the application) left its octets
//   wb_start()                 the WebSocket is open
//   wb_receive(len)            one WebSocket message is staged
//   wb_next() -> len           moves the next message to send to wb_out; 0 when there is none
//   wb_random_wanted() -> len  how many random octets the module's pool is short
//   wb_random(len)             random octets are staged
//   wb_tick(now_ms, unix_ms)   a monotonic clock and the time of day
//   wb_closed()                the WebSocket is gone
"use strict";

window.wasmbridge = {
  // `update(why)` runs after every call; `why` is set once, when the bridge stops.
  async start({ wasm, socket = "ws", tick = 10, update = () => {} }) {
    const { instance } = await WebAssembly.instantiateStreaming(fetch(wasm), {});
    const x = instance.exports;
    const url = new URL(socket, location.href);
    url.protocol = "ws:";
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    let dead = false;
    let timer = 0;

    const stage = (bytes) => {
      const at = x.wb_stage(bytes.length);
      new Uint8Array(x.memory.buffer, at, bytes.length).set(bytes);
      return bytes.length;
    };
    const out = (length) => new Uint8Array(x.memory.buffer, x.wb_out(), length).slice();

    const random = () => {
      const want = Math.min(x.wb_random_wanted(), 65536);
      if (want > 0) {
        const bytes = crypto.getRandomValues(new Uint8Array(want));
        x.wb_random(stage(bytes));
        bytes.fill(0);
      }
    };

    const stop = (why) => {
      if (dead) return;
      dead = true;
      clearInterval(timer);
      ws.close();
      update(why);
    };

    // Runs one call into the module, then sends what it queued. A trap ends everything.
    const call = (f) => {
      if (dead) return undefined;
      try {
        random();
        x.wb_tick(performance.now(), Date.now());
        const result = f(x, stage, out);
        for (let n = x.wb_next(); n > 0; n = x.wb_next()) {
          const message = out(n);
          if (ws.readyState === WebSocket.OPEN) ws.send(message);
        }
        update();
        return result;
      } catch (e) {
        stop("the module stopped: " + (e && e.message ? e.message : "trap"));
        return undefined;
      }
    };

    ws.onopen = () => {
      call(() => x.wb_start());
      timer = setInterval(() => call(() => {}), tick);
    };
    ws.onmessage = (e) => call(() => x.wb_receive(stage(new Uint8Array(e.data))));
    ws.onclose = () => {
      call(() => x.wb_closed());
      stop("the host connection closed");
    };

    return { call };
  },
};
