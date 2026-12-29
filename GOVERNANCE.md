# Governance & Clean-Room IP Covenant

Galt exists to expand access to efficient, focused AI tooling **without extracting value from or infringing upon any third-party intellectual property or terms of service**.

## Four Non-Negotiable Principles
1. **Right-Sized Intelligence (The 60/40 Split):** Never burn frontier compute on tasks a small, verified specialist or deterministic tool can solve reliably. Route upward only when complexity demands it.
2. **Ecosystem Symbiosis, Not Extraction:** Frontier providers are partners in the workflow—not free datasets to scrape. Lowering the floor cost of routine execution expands the market of users and small businesses who can maintain paid frontier subscriptions for high-leverage work.
3. **Strict Clean-Room Provenance:**
   - Outputs from proprietary models (`tos_class = 'proprietary'`) are **hard-locked** to `trainable = 0` in Go code and SQLite.
   - They may improve a user's private local recipe cache, but may **never** be exported to shared fine-tuning datasets or baked into published Cartridge weights.
   - Only `open_permissive` (Apache-2.0, MIT, CC0-1.0) or `user_local` executions that pass deterministic verification (`verified_pass = 1`) are eligible for Forge training exports.
4. **Verification Over Vibes:** A cached recipe or trained micro-model only earns promotion when it passes deterministic checks (compilers, linters, dry-runs, unit tests) and demonstrably beats the unadapted base socket.

## Contributor Guidelines
- Every contributed Cartridge must declare its exact `license`, `base_socket`, and `provenance.clean_room` fields.
- Never commit API keys, proprietary transcripts, or unverified recipes.
- Untrusted verification commands must run sandboxed (rootless Podman/Docker with `--network=none`).
