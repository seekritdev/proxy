# seekrit-hosted HTTPS proxy

A trusted launcher opens a session with seekrit. The agent gets an `HTTPS_PROXY` URL, a CA bundle, and its usual provider environment variables filled with literal `{{seekrit:NAME}}` placeholders. Tools continue calling their normal HTTPS endpoints. This is a preview implementation. The proposed service hostname is `egress.seekrit.dev`. The existing `proxy.seekrit.dev` serves software downloads.

## Configure access in seekrit

1. In your organization's **Agents** page, choose the agent identity and environment. Add a rule for the provider host, HTTPS port, methods, paths, and allowed secret names. For the example below, allow `GET /v1/models` on `api.openai.com:443` with `OPENAI_API_KEY`. Sign and publish the policy.
2. In **Trust anchor → Hosted HTTPS proxy setup**, copy the organization ID, agent ID and publishing admin's signer thumbprint to the trusted launcher. Confirm the thumbprint with that admin and keep the pin in your deployment configuration. A signer change requires a new pin and session.
3. Give the launcher a dedicated, environment-bound seekrit service token in `SEEKRIT_TOKEN`. Choose an environment and groups containing only the values you intend to delegate. The hosted service receives the **full** token, including its decryption key. It can read every value that token can resolve and sees intercepted requests to allowed hosts. This version supports the same v2 service tokens and legacy-generation grants as the local Rust proxy.

## Open a session

From a checkout of this public repository, run the launcher with Node 24. Use a trusted machine or job separate from the agent. The output directory must be new. Set `SEEKRIT_HOSTED_ORIGIN` to the operator-provided HTTPS origin when testing a staging deployment.

```sh
# SEEKRIT_TOKEN is supplied by the launcher's secret store.
export SEEKRIT_ORG_ID='org_…'
export SEEKRIT_AGENT_ID='agt_…'
export SEEKRIT_SIGNER_THUMBPRINT='…'
node hosted/session.mjs create ./agent-session
```

Deliver **only** `proxy.env` and `ca.pem` to the agent through its secret mount. `proxy.env` contains a 15-minute password for this agent's published rules. The CA bundle contains public certificates, including the session CA and the launcher's default trust roots. Keep the trust bundle scoped to the workload.

For example, in an agent with the two files mounted at `/run/seekrit`:

```sh
set -a
. /run/seekrit/proxy.env
set +a
export CURL_CA_BUNDLE=/run/seekrit/ca.pem
export OPENAI_API_KEY='{{seekrit:OPENAI_API_KEY}}'

curl --fail --silent --show-error https://api.openai.com/v1/models \
  -H "Authorization: Bearer ${OPENAI_API_KEY}"
```

For Python Requests, set `REQUESTS_CA_BUNDLE=/run/seekrit/ca.pem`. For Node clients that support environment proxies, set `NODE_EXTRA_CA_CERTS=/run/seekrit/ca.pem` and enable the client's environment-proxy support. Each tool must support HTTPS proxies and trust the session CA. An `HTTPS_PROXY` setting governs cooperating clients. Enforce network egress separately if the workload must use the proxy for all traffic.

To close the session from the launcher:

```sh
node hosted/session.mjs revoke ./agent-session
```

Revocation and expiry terminate open CONNECT tunnels, including streaming responses, and reject new connections using the same password. To continue past fifteen minutes, open a new session and deliver both new files to a fresh client. Each CONNECT and each subsequent HTTP request checks the current seekrit token grant and signed policy. Disabling the identity or revoking its service token blocks its next request. An already-streaming response ends on explicit session revocation or expiry.

## What runs in the hosted process

The TLS listener issues a fresh password and interception CA per session. It holds the service token, CA private key and decrypted values in memory. Only the authentication component of the service token goes to the seekrit API. The listener uses the local proxy's implementation for destination checks, upstream TLS, policy evaluation, placeholder substitution in headers, paths and bodies, and streaming response scrubbing. The local scrubber's documented limits apply, including its eight-byte minimum for a credential echo. Unlisted destinations and private network addresses are denied. An upstream redirect comes back to the client for a new authorization check.

The bootstrap API is ordinary HTTPS. Clients must verify the outer server certificate and disable redirects when sending credentials.

| Request | Credential | Result |
| --- | --- | --- |
| `POST /v1/sessions` with JSON fields `orgId`, `agentId` and `signerThumbprint` | `Authorization: Bearer <full v2 service token>` | `201` with `proxyPassword`, `caCertificate` (PEM), and `expiresAt` (Unix seconds) |
| `CONNECT host:port` | HTTP Basic proxy authentication with username `agent` and the session password | TLS interception using that session's CA for a permitted destination |
| `DELETE /v1/session` | `Authorization: Bearer <proxyPassword>` | `204` after revocation, or `401` for an unknown or expired password |

The pilot uses one container per deployment, with 128 sessions, 32 active tunnels total and 16 per session. A process restart invalidates its sessions. Each request fetches live policy and ciphertext, so the seekrit API must be reachable. The service exports no request logs or credential material by default.

## Configure Cloudflare as the seekrit operator

1. Use a Cloudflare zone with Containers and Spectrum Worker-origin TCP access. Cloudflare currently supports one Worker-origin Spectrum application on one TCP port per Pro or Business zone without Spectrum Enterprise. If the SSH pilot already uses that allocation, both pilots need separate eligible zones or an appropriate Spectrum plan. [Spectrum requirements](https://developers.cloudflare.com/spectrum/how-to/route-tcp-traffic-to-a-worker/)
2. From the **standalone public checkout**, select the reviewed commit. The Wrangler configuration builds the image with `PROXY_BINARY=seekrit-hosted-proxy`, the vendored Rust crates and the checked-in lockfile. To reproduce it independently, run `docker build --build-arg PROXY_BINARY=seekrit-hosted-proxy -t seekrit-hosted .`. With Docker running, deploy the Worker and bound container using the configuration below. Record the commit and deployed image digest for the rollout.
3. Install the public certificate chain and its private key for the endpoint as Worker secrets. Use a certificate trusted by the agents' normal TLS stacks. Keep the key files outside the checkout. Updating Worker secrets takes effect for the Rust server on its next container start. Coordinate that restart with session renewal.
4. In **Spectrum → Create application**, choose TCP, the proxy hostname, port **443**, and the **Worker** origin `seekrit-hosted-agent-proxy`. Use TCP passthrough so Rust terminates the outer TLS connection. The configured local development port is 8788 and the Rust port inside the container is 8443. Customers only set up their seekrit policy and launcher. [Worker origins](https://developers.cloudflare.com/spectrum/how-to/route-tcp-traffic-to-a-worker/) · [Cloudflare's container TCP example](https://developers.cloudflare.com/containers/examples/bidirectional-grpc/)

```sh
npx --yes wrangler@4.160.0 deploy --config hosted/cloudflare/wrangler.jsonc
npx --yes wrangler@4.160.0 secret put SEEKRIT_PROXY_TLS_CERT --config hosted/cloudflare/wrangler.jsonc < /secure/endpoint-chain.pem
npx --yes wrangler@4.160.0 secret put SEEKRIT_PROXY_TLS_KEY --config hosted/cloudflare/wrangler.jsonc < /secure/endpoint-key.pem
```

## Verify from source

```sh
cargo test --locked
# Runs the public launcher and a real curl using HTTPS_PROXY against local TLS fixtures.
cargo test --locked --lib launcher_and_curl -- --ignored
```

The integration suite uses a signed agent policy, encrypted seekrit test vectors and local TLS endpoints. It checks that the provider receives the decrypted credential, the client gets a scrubbed response, the service token's private key stays out of control-plane requests, sessions have independent CAs, and revocation and expiry sever open streams. The Rust listener, launcher, Cloudflare ingress and test suite are MIT-licensed. [Public source](https://github.com/seekritdev/proxy)
