# AGENTS.md — Rules for Coding Agents

This repository is a research prototype. Correctness, reproducibility, and an honest threat model matter more than feature velocity.

## Read first

1. [README.md](README.md) — scope, build, experiments
2. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — authoritative security scope
3. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components and protocols
4. [PLAN.md](PLAN.md) — current milestone, decisions, open questions

**`PLAN.md` is the single source of truth for progress.** If work is not reflected there, it is not done.

## Session protocol

### At session start

1. Read this file.
2. Read the **Current state** section of [PLAN.md](PLAN.md).
3. Run `git log --oneline -10` and `git status`.
4. Summarize where the project stands and what the next step is before writing any code.

### At session end

The session ends when the user says we are ending the session.

1. Make sure the build and tests pass and report the result honestly.
2. Update the **Current state** section of `PLAN.md`.
3. Tick milestone items only if their tests pass.
4. Append any decision made to the decision log with a one-line reason.
5. Show `git diff PLAN.md`.

Never mark something **Done** if it is untested or failing; put it under **In progress** instead.

Do not run `git commit` yourself. At the end of each milestone step, propose a commit message and let the user run the commit.

## Non-negotiable rules

### 1. Crypto: libsodium only

- Use libsodium for **all** cryptography: `crypto_sign_keypair`, `crypto_sign_detached`, `crypto_sign_verify_detached`, `randombytes_buf`.
- Never implement a cryptographic primitive, encoding, padding scheme, or RNG.
- Never add OpenSSL, BoringSSL, Crypto++, or another crypto dependency.
- Never compare secrets with `==`; use the constant-time helpers where applicable. Zero secret buffers with `sodium_memzero`.
- Never log private keys, seeds, or raw credentials.
- Only exception: splitmix64 seed mixing in `FaultNetwork` (non-cryptographic simulation seeding). Keys, nonces and anything security-relevant must come from libsodium.

### 2. Test every new function

- Every new function gets a Catch2 test, including at least one failure path.
- Every bug fix gets a regression test that fails before the fix.
- Security-relevant branches must be tested explicitly: duplicate signers, insufficient threshold, unknown signer, tampered bytes, replay/wrong epoch, revoked subject, revoked signer, merge order.
- Unit tests must be deterministic. No `sleep`, no wall-clock dependence, no real sockets when `InMemoryTransport` or a fake clock suffices.
- Integration tests may use real sockets but need bounded deadlines and fixed seeds.

### 3. Keep functions small

- One responsibility per function; aim for roughly 40 lines or fewer.
- Prefer early returns and guard clauses over deep nesting.
- Separate crypto, encoding, protocol, and transport concerns.
- No global mutable state. Use RAII and explicit ownership.
- Do not add abstractions that the current milestone does not need.

### 4. Do not change the threat model without asking

- `docs/THREAT_MODEL.md` defines the assumptions, out-of-scope items, and claimed guarantees.
- Do not silently widen the scope, weaken an invariant, change `t > f`, or reinterpret “revocation wins.”
- If the implementation needs a deviation, **stop and ask**. Record the resolution in the `PLAN.md` decision log and update the affected docs.

### 5. Propose a commit after each milestone step

- Do not run `git commit`; the user runs commits.
- Propose a commit only when the build and full test suite pass.
- One logical change per proposed commit. Do not mix refactors with behavior changes.
- Include updates to `PLAN.md` checkboxes, decision log, and open questions.
- Suggested message format: `m2: reject duplicate signers in certificate verification`.

### 6. Stay in scope

- Implement only the current milestone and its acceptance criteria.
- No new dependencies without approval.
- No speculative “production hardening” that is not in the plan.
- No source code before M1; this repository starts as documentation.

### 7. Keep docs true

- If behavior, CLI flags, wire formats, or defaults change, update README/ARCHITECTURE in the same commit.
- Record experiment results with commit hash, seed, config, and artifact path.
- Do not report numbers that cannot be reproduced.

## Build and test

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

macOS arm64 prerequisites:

```sh
brew install cmake libsodium zeromq cppzmq
```

If Homebrew packages are not found: `-DCMAKE_PREFIX_PATH="$(brew --prefix)"`.

## Coding conventions

- C++17, namespace `ztm`.
- Types `PascalCase`; functions and variables `snake_case`; private members trailing underscore.
- Headers use `#pragma once`; include what you use.
- Compile with warnings enabled (`-Wall -Wextra -Wpedantic`); do not merge new warnings.
- Prefer `std::array`/`std::vector` and explicit-width integers for wire formats.
- All signed/encoded data uses the canonical fixed-width format; never serialize signed bytes from JSON, maps, or unspecified layouts.
- Error handling at trust boundaries is explicit: malformed network input returns a typed rejection, never an exception that escapes the parser.

## Determinism and experiments

- All simulations use a seeded RNG; the seed is part of the config and the output metadata.
- Fault decisions have a fixed order. Do not iterate over unordered containers when order affects a trace or signed bytes.
- Protocol logic never reads wall-clock time; use a monotonic clock for timeouts only.
- The same seed, config, and message schedule must produce the same event trace.
- Never use OS fault injection (`tc`, `netem`, firewall rules) for experiments.

## Security hygiene

- Treat every network message as hostile: validate version, lengths, count bounds, and encoding before use.
- Verify signatures before acting on any security-relevant field.
- Never count a signer twice; never count a revoked or unknown signer.
- Check revocations before trusting a peer or a certificate.
- Reject unknown protocol versions and trailing bytes.
- Do not “fix” a failing security test by relaxing the assertion or lowering the threshold.

## Definition of done

- [ ] Implementation matches the documented design (or docs are updated)
- [ ] Every new function has tests, including failure paths
- [ ] Full build and `ctest` pass
- [ ] `PLAN.md` is updated
- [ ] Commit is proposed with a milestone-prefixed message (user runs it)

## When to ask

Ask before:

- changing the threat model, assumptions, out-of-scope list, or security invariants;
- changing threshold semantics, revocation precedence, or epoch handling;
- adding a dependency or a new build requirement;
- weakening a test or skipping a failure path;
- making an irreversible design choice not covered by `PLAN.md`.

Record the answer in the `PLAN.md` decision log so the next agent inherits it.
