# Agent instructions (StampedFi protocol repo)

You are working in **`stampedfi-protocol`**: Rust on-chain programs (`stamped_protocol`, `stamped_gifts`) and MIT TypeScript packages (`@stampedfi/sas-verifier`, `@stampedfi/pixel-dna`, `@stampedfi/mcp`).

## Docs rule (required)

Whenever you implement, change, or remove a feature or program, update the affected docs in the same change, including the status and evidence in [`stampedfi/docs/ABOUT_MISSION_ROADMAP.md`](https://github.com/AbsCodeX/stampedfi/blob/main/docs/ABOUT_MISSION_ROADMAP.md). Never mark anything Released, deployed, or live; only Abs decides that.

Also update this repo’s [`README.md`](./README.md) and [`docs/STATUS.md`](./docs/STATUS.md) when behavior or web dependencies change.

## Scope & safety

- Do not commit secrets, private keys, env values, or program IDs in Markdown or agent rules.
- Match existing Pinocchio / TypeScript style; keep imports at file top.
- Run `npm test` and relevant `cargo test` when you change programs or SDKs.

## Product context

Cross-repo status tags and evidence paths live in the web repo baseline linked above. On-chain proof-of-calls is **Building** end-to-end: programs exist here; the trading app still uses off-chain signed stamps until wired.