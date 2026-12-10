# TrustedRouter for DeepSeek Harness

A [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) plugin that adds two things:

- **A ready-made TrustedRouter provider.** Paste a key and pick `trustedrouter/trusted`, which runs DeepSeek V4.1 Flash first and only on confidential-GPU providers (Tinfoil and Privatemode), so the GPU host can't read your prompts or code. If no such route is available, the request fails instead of falling back to a less private one.
- **A `trustedrouter_attest` tool.** Ask the agent "can TrustedRouter see my code?" and it checks, live, that TrustedRouter's gateway is running a published release image in a Google Confidential Space enclave, bound to the TLS connection it just opened.

## Install

Requires DeepSeek Harness 0.2.3 or later.

```sh
dsh plugin --profile web add github:Lore-Hex/dsh-trustedrouter
```

Restart DeepSeek Harness. If it asks for an API key on first launch, choose **Configure later**: that box only sets up DeepSeek's own provider. Then either open **Settings → Models**, find **TrustedRouter** and enter your key, or set `TRUSTEDROUTER_API_KEY` in the environment that runs DeepSeek Harness. Get a key at [trustedrouter.com](https://trustedrouter.com/console/api-keys). Pick a TrustedRouter model in the model picker.

## Models

| Model | What it does |
|---|---|
| `trustedrouter/trusted` | Confidential GPUs only (Tinfoil, Privatemode), with provider-side E2EE and zero data retention. Prefers DeepSeek V4.1 Flash and falls back to other open models in the same tier. Recommended. |
| `deepseek/deepseek-v4.1-flash` | DeepSeek V4.1 Flash on any provider that serves it, including ones that don't confirm which countries they run in. |
| `trustedrouter/zdr` | Zero-data-retention providers only. May answer with a model other than DeepSeek. |
| `trustedrouter/e2e` | Verified confidential compute, provider E2EE and ZDR. May answer with a model other than DeepSeek. |

Each model caps output at 8,192 tokens per request. TrustedRouter reserves credit for the maximum output up front, so without a cap a coding agent's default (128k tokens) would need tens of cents of balance just to start a request. For longer answers, raise **Max output tokens** for the model under **Settings → Models**.

More models: add their IDs from the [catalog](https://trustedrouter.com/models) under the provider on the Models page.

## What the attestation check proves

`trustedrouter_attest` (or `npm run attest` in this repo) opens a TLS 1.3 connection to the gateway, sends a fresh random nonce, and checks that the returned evidence:

1. is signed by Google Confidential Space (`confidentialcomputing.googleapis.com`, audience `quill-cloud`) and is current;
2. contains our nonce, this connection's TLS exporter and the certificate we were served, so it describes this connection and isn't replayed;
3. reports debugging disabled since boot;
4. names a container image digest listed as an accepted release in [gcp-release.json](https://trustedrouter.com/trust/gcp-release.json), and reports the source commit that release was tagged with.

The release list is published by TrustedRouter on trustedrouter.com. The check proves the enclave runs one of those images; tying an image back to its source is a separate step (rebuild it from the tagged commit, or compare against the release pipeline in the gateway repo).

It proves the gateway hop, not the upstream provider. Upstream privacy comes from the route you pick, which is why `trustedrouter/trusted` is the default. The check is a JavaScript port of the GCP path of TrustedRouter's [reference verifier](https://github.com/Lore-Hex/quill-cloud-proxy/blob/main/tools/verify-attestation.py); see [who can see your data](https://trustedrouter.com/who-can-see-your-data).

## Links

- Setup guide without the plugin: [trustedrouter.com/docs/deepseek-harness](https://trustedrouter.com/docs/deepseek-harness)
- Trust and attestation: [trustedrouter.com/trust](https://trustedrouter.com/trust)

## License

MIT
