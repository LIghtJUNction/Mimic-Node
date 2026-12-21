# 0.2.2

- Update if-addrs to 0.16.0, rand to 0.10.5, serde to 1.0.230, and Tokio to 1.54.2.
- Validate the combined dependency updates with the real sing-box VLESS/Reality and Hysteria2 integration smoke tests.
- Preserve existing release asset bytes on retries; do not overwrite a published build.

# 0.2.1

- Refresh the compatible Rust dependency graph, including TOML, Base64, if-addrs and dirs.
- Migrate X25519 to version 3 and verify generated keys against the RFC 7748 public test vector.
- Preserve Reality private-key decoding and improve test fixture ALPN negotiation.
- Resolve the Cargo target directory before CLI smoke tests and refresh GitHub Actions pins.

# 0.2.0

- Restore compatibility with sing-box 1.14 and repair default, wizard, DNS, Hysteria2 and client configuration generation.
- Generate valid Reality key pairs, preserve private configuration permissions and reject invalid staged changes before activation.
- Locate managed VLESS inbounds by protocol instead of position; preserve other protocols during user management.
- Repair selective configuration migration and keep-user reset without dropping Reality credentials.
- Provide AUR stable and Git package recipes, complete systemd units and an installer that preserves node state.
- Replace machine-specific tests with isolated CLI lifecycle tests and real local sing-box traffic checks.
- Add manual verification, version-tag release and optional AUR publishing workflows.
