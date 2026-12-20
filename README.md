# Sentinela Dot relay template

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https%3A%2F%2Fgithub.com%2Fpachola2020%2Fsentinela-dot-relay-template)

A Cloudflare Worker with two SQLite-backed Durable Objects for a signed GitHub
canary, an optional branch-to-comment broker, and authenticated receipts.
This template contains no account configuration, test payloads, secrets, or
production source. Deployment starts disabled: only GET /healthz works.
Use a Workers Free account. No cron, Actions, or paid service is configured.

Activation is separate from deployment. Select one private lab repository,
one draft PR, and a separate receipt issue. Configure those IDs and the
fixture SHA/path/digest in runtime variables. Store app credentials and
control/HMAC/signing keys only in runtime Secrets; never in Git or build logs.
Do not enable the canary before pinning its expected app identity,
the signing public key and the receipt origin. Use a short authorization
window; disable it after the test.
