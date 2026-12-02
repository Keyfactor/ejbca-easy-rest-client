# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Erce is the Easy REST Client for EJBCA: a FOSS, self-contained Gradle/Java CLI that talks to EJBCA's REST API as an alternative to the EJBCA CLI, SCEP and CMP. It also contains X.509 and OCSP stress-test commands. It is a community project (Keyfactor, LGPL 2.1+), so source files carry the **Keyfactor Community** license header; copy the header from an existing file when creating new ones.

## Build

- Gradle wrapper only: `./gradlew build` compiles, builds `build/erce-<version>.jar` and copies runtime dependencies to `build/lib/` (the jar's `Class-Path` points there).
- Run: `java -jar build/erce-<version>.jar --help`. Main class is `com.keyfactor.ejbca.client.ErceClient`.
- Java 17 source compatibility.
- Sources are in `src/main/java` and tests in `src/test/java` (the Gradle defaults). Service manifests are in `src/main/resources/META-INF/services`.
- Dependencies resolve from Maven Central plus the bundled jars in `lib/` (`flatDir`). Be restrictive with new dependencies: they need a permissive, redistributable license.

## Code layout

Package `com.keyfactor.ejbca.client`. Each CLI command is a class registered via the `META-INF/services` manifest. Commands that call the EJBCA REST API extend `ErceRestCommandBase`; others (such as the OCSP stress test) extend `ErceCommandBase` directly. Commands are grouped by subpackage (`ca`, `certificate`, `configdump`, `enroll`, `stress`) plus top-level commands such as `GetStatusCommand` and `RevokeCommand`. When adding a command, follow an existing one in the same area and register it in the service manifest. Update the "Supported Endpoints" or command documentation in `README.md` when behavior or flags change.

When EJBCA offers an endpoint in more than one REST API version (for example `v1/certificate/search` and `v2/certificate/search`), implement only the latest version. Don't add commands for superseded versions.

Shared options are registered and parsed in the base classes: `ErceCommandBase` only parses and strips them, and `ErceRestCommandBase` registers the REST options: the authentication keystore, `--hostname` and the server TLS trust options (`--truststore`, `--trust-authkeystore-chain`, `--insecure`). REST commands get the TLS context from `getSslContext()`; never build one with a trust-all strategy elsewhere.

## Conventions

- Follow the style of the surrounding code (imports, naming, Javadoc, logging via log4j). Do not refactor unrelated code.
- Keep it simple; build only what is needed now. Document intent, not mechanics.
- Never use real or customer data, hostnames, credentials or keystores in code, tests, docs or examples. Use RFC-reserved domains (`example.com`, `.test`), reserved IPs and example identities.
- Never commit secrets, keystores or generated output (`build/`, `.idea/`).
- Tests use **JUnit 5 (Jupiter)**, live in `src/test/java/` (run with `./gradlew test`), and must not depend on a running EJBCA unless clearly separated as system tests. Unit test classes end in `UnitTest`.

## Commits and versioning

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `perf:`, `test:`, `build:`, with `!` or a `BREAKING CHANGE:` footer for breaking changes).

**Every change that is merged must also bump `version` in `build.gradle.kts`, in the same PR, according to semver and the commit types:**

- `feat:` → minor bump (1.10.2 → 1.11.0)
- `fix:`, `perf:` → patch bump (1.10.2 → 1.10.3)
- breaking change (`!` / `BREAKING CHANGE:`) → major bump (1.10.2 → 2.0.0)
- `docs:`, `chore:`, `test:`, `refactor:`, `build:` that do not change shipped behavior → no bump needed, unless the user asks for one

When a PR contains several commit types, apply the highest-precedence one (major > minor > patch). Before bumping, check the current version in `build.gradle.kts` and on `main` (`git fetch && git show origin/main:build.gradle.kts | grep '^version'`) so a concurrent merge does not cause a duplicate or skipped version. Mention the bump in your summary. Do not commit unless explicitly asked.

On every version bump, also update the jar version in all `README.md` usage examples (`erce-<version>.jar`) to the new version, in the same PR. Leave other version numbers in the README alone, such as "Changed in X.Y.Z" notes and the supported EJBCA version.
