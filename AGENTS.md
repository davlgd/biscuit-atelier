# Biscuit Atelier

Read README.md and examples/atelier/README.md. Write project documentation in English. Keep the two user interfaces in French.

- Keep station logic in safe no_std Rust with fixed storage and no allocation. Require an authenticated sealed chain and explicit policy 0 Allow. Check all full revocation IDs. Keep driver calls and FFI in the device adapter.
- Treat the C mutex, initialization order, task stacks, buffer lengths and storage format as part of the ABI contract. Review changes on both sides. Do not retain token or output pointers.
- Run formatting, strict Clippy, debug and release tests, both host stations and the RV32 device build. Record the revision and the tested limits. Ask for adversarial review before hardware trials and explicit agreement on the final revision before publishing.
- Keep the work local unless otherwise authorized. Never export build directories, private settings, firmware images or grants. Verify board identity, partition map and backups before flashing. Preserve the user application and revocations during measurements.
