# Local Chat model settings

Chat Mode keeps its existing local Heretic model and authenticated inference path. The settings below apply only to the local chat gateway. Work Mode still has its independent 150-second explanation limit and its existing authorization, cancellation, execution and resource boundaries.

| Environment setting | Default | Valid range / behavior |
|---|---:|---|
| `HEXB_CHAT_MAX_CONTEXT_TOKENS` | 8192 | 1024–8192; this application ceiling remains below the model metadata maximum and is not an unlimited-context claim. |
| `HEXB_CHAT_MAX_OUTPUT_TOKENS` | 4096 | 16–4096; request must also fit within half of the selected context budget. |
| `HEXB_CHAT_REQUEST_TIMEOUT_SECONDS` | 600 | 30–600; app request deadline, HTTP client and host gateway should use the same value. |
| `HEXB_CHAT_KEEP_ALIVE` | `30m` | Ollama model retention after an inference; model/server resource policy still applies. |
| `HEXB_CHAT_TEMPERATURE` | 0.3 | 0–2. |
| `HEXB_CHAT_TOP_P` | 0.9 | 0.01–1. |
| `HEXB_CHAT_REPEAT_PENALTY` | 1.05 | 0.5–2; used by Ollama. |
| `HEXB_CHAT_RETRIES` | 1 | 0–1 retries, only for a connection-level failure before any answer text is emitted. |

Chat concurrency remains one request at a time because the currently verified runtime is a single local model runner. The host agent rejects a second inference while that slot is occupied. This prevents contention and uncontrolled model-memory growth; no setting here raises concurrency.

New chats request 2,048 output tokens by default. The frontend offers larger budgets only when they fit the selected context. A length finish is still shown as interrupted with partial text retained. Only a recognized model completion marker is marked complete. Conversation records remain in PostgreSQL; context pressure compacts older history into bounded verbatim excerpts while keeping original messages saved.

To tune settings, set the same `HEXB_CHAT_REQUEST_TIMEOUT_SECONDS` on the local application service and the user-level `hexbounty-kali-host-agent.service`, then restart only those services. Set other host values on the host-agent service. Keep environment overrides private and within the listed ranges. Changes do not affect the UID 996 worker or grant the model tools.
