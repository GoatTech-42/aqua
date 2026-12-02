# Config-defined providers

Add a provider or model without a rebuild: point `AQUA_EXTRA_PROVIDERS_FILE` at a JSON
file and restart. Unset (or blank) means the compiled-in registry only, exactly as before.

Entry format (see `providers.example.json`):

| field | notes |
| --- | --- |
| `id` | lowercase letters, digits, `-`, `_`. Must not match a built-in provider id or another entry. |
| `base_url` | must be `https://`. |
| `key_env` | name of the env var that holds the API key. The key is never in the file. |
| `models` | non-empty list of `{public, upstream[, context]}`. `public` cannot be `auto`, cannot contain the provider id, and must be unique within the entry. |
| `status` | `off`, `personal` (owner keys only) or `friends`. |
| `alias_eligible` | defaults to **false** for file entries. When false the provider is never a candidate for the `auto` alias; it is reached only when a request names one of its public model ids. Built-in providers stay alias-eligible. |

A bad file stops the service at start with `aqua: invalid AQUA_EXTRA_PROVIDERS_FILE: <reason>`.
Entries are never silently dropped. A missing key env var is not an error: the provider loads
but is not "configured" and does not serve.

Unknown providers are not zero-retention verified, so the ZDR-only preference excludes them.

`compare.py OLD_BIN NEW_BIN` starts two binaries on loopback with fake keys and a temp state
path, queries `/v1/models`, `/v1/admin/providers`, `/v1/admin/resolve` and `/v1/settings`, and
prints a diff. It never calls an upstream.
