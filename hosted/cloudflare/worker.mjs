import { DurableObject } from "cloudflare:workers";

const port = 8443;
const options = { allowHalfOpen: true, secureTransport: "off" };

async function relay(incoming, outgoing) {
  try {
    await outgoing.opened;
    await Promise.all([
      incoming.readable.pipeTo(outgoing.writable),
      outgoing.readable.pipeTo(incoming.writable),
    ]);
  } finally {
    await Promise.allSettled([incoming.close(), outgoing.close()]);
  }
}

async function readyPort(container) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const candidate = container.getTcpPort(port).connect(`10.0.0.1:${port}`, options);
    try {
      // On a cold start the port binding can open and immediately close before Rust listens.
      const live = await Promise.race([
        candidate.opened.then(() => scheduler.wait(100)).then(() => true),
        candidate.closed.then(() => false, () => false),
        scheduler.wait(1000).then(() => false),
      ]);
      if (live) return candidate;
    } catch {
      // Retry only before reading any client bytes.
    }
    await candidate.close().catch(() => {});
    await scheduler.wait(100);
  }
  throw new Error("hosted proxy container did not become ready");
}

export class HostedProxyContainer extends DurableObject {
  async connect(socket) {
    const container = this.ctx.container;
    try {
      if (!container.running) {
        const { SEEKRIT_PROXY_TLS_CERT, SEEKRIT_PROXY_TLS_KEY } = this.env;
        if (!SEEKRIT_PROXY_TLS_CERT || !SEEKRIT_PROXY_TLS_KEY) throw new Error("missing endpoint TLS secrets");
        container.start({
          enableInternet: true,
          entrypoint: ["/seekrit-hosted-proxy"],
          env: { SEEKRIT_PROXY_TLS_CERT, SEEKRIT_PROXY_TLS_KEY },
        });
      }
      // Keep an idle registration alive for its full fifteen-minute lifetime.
      await container.setInactivityTimeout(20 * 60 * 1000);
      await relay(socket, await readyPort(container));
    } finally {
      await socket.close().catch(() => {});
    }
  }
}

export default {
  async connect(socket, env) {
    // TLS hides the session password until the Rust listener. Send bootstrap, CONNECT
    // and revoke to the same bounded container for this pilot hostname.
    const shard = env.HOSTED_PROXY.getByName("pilot");
    await relay(socket, shard.connect("proxy:8443", options));
  },
};
