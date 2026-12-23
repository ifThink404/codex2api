# Model pricing

Rates are USD per one million tokens. The OpenAI defaults were checked against
https://developers.openai.com/api/docs/pricing on 2026-10-10.

The **Long-context billing** switch at the top of `/model-pricing` applies to all
models and defaults to enabled, including upgrades. Turning it off keeps input,
cached-input, and output billing on the short-context rates for the selected
service tier; Fast/Priority/Ultrafast and Flex policies still apply. Image billing
is unchanged. This is a gateway billing policy, not an upstream price or context
limit setting.

Changes save immediately through `PUT /api/admin/model-pricing/billing` with
`{"long_context_billing_enabled": false}` (or `true`). Stored long-context prices
and thresholds are retained. Price sync, model-price reset, and unrelated settings
saves cannot overwrite the switch. It survives restarts and propagates through
the existing settings outbox to other instances. Billing reads an atomic in-memory
flag, with no per-request database query. Already recorded billed amounts are not
rewritten; the existing historical cost-detail display still uses current rates
scaled to the recorded amount.

| Model | Input | Cached input | Output | Long input | Long cached input | Long output |
| --- | --- | --- | --- | --- | --- | --- |
| gpt-6.1-sol | 2 | 0.10 | 10 | 4 | 0.20 | 15 |
| gpt-6-sol | 2 | 0.20 | 10 | 4 | 0.40 | 15 |
| gpt-6-luna | 0.10 | 0.01 | 0.50 | 0.20 | 0.02 | 0.75 |
| gpt-5.6-sol | 4 | 0.40 | 20 | 8 | 0.80 | 30 |
| gpt-5.6-cyber | 12.50 | 1.25 | 75 | — | — | — |
| gpt-5.5-cyber | 12.50 | 1.25 | 75 | — | — | — |

GPT-5.6 Sol is a promotional rate published at least through 2026-11-21. Use the
official pricing sync to follow future changes. Fast uses the existing 2x rule.
The gateway deliberately keeps its existing policies: Astra has no long-context
surcharge. Ultrafast uses six times the active Standard rates, including custom
and long-context prices; Fast/Priority overrides do not replace those rates.
These are local policies, not API tariffs. Already recorded charges are retained.

The pricing page and official sync include saved catalogs of every SIWC child,
including paused parents and disabled children. This does not add those models
to the native Codex registry or change route permissions. A child model refresh
updates its saved catalog; opening pricing then includes the new model.

Cyber is priced separately from Sol, including the Red Daybreak alias. Blue
continues to use Sol. Reasoning-effort aliases of GPT-6.1 Sol share the base rate;
existing exact custom alias prices retain their higher precedence.

`gpt-6-terra` keeps its previous local price and displays an unverified-official-
price notice. Models without a complete price, such as `gpt-reserve`, display a
generic-fallback notice. The gateway does not invent an official rate for them.

Upgrade behavior: **custom > synced > built-in** remains unchanged. Upgrading
changes built-in defaults only; persisted synced prices can be updated with
**Sync official pricing** on the pricing page. Custom prices are not overwritten,
and historical usage charges are not rewritten. The legacy JSON URL can point
to a separately maintained repository; use the official sync for current rates.
