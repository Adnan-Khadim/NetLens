# Contributing to NetLens

Thank you for your interest in contributing to **NetLens**!

## Development Workflow

1. Fork the repository and create a branch from `main` using a descriptive prefix:
   - `feat/<short-description>` for new features
   - `fix/<short-description>` for bug fixes
   - `docs/<short-description>` for documentation updates
   - `chore/<short-description>` for build, CI, or maintenance tasks
2. Keep pull requests focused and atomic.
3. Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (e.g., `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).

## Engineering Standards

- **Threading & Concurrency**: Keep all network I/O and long-running scans off the main thread (`Dispatchers.IO`) and expose state via Kotlin `Flow` / `StateFlow`.
- **UI & Design Tokens**: Follow the flat matte Material 3 color tokens and layout guidelines documented in [`NETLENS_SPEC.md`](NETLENS_SPEC.md) (no drop shadows, gradients, or neon glow effects).
- **Responsible-Use Guardrails**: Preserve safe default scan concurrency limits, subnet bounds, and read-only auditing behavior—do not introduce credential brute-forcing or exploitation payloads.
- **Repository Hygiene**: Never commit `local.properties`, `.idea/`, `.gradle/`, build outputs, API keys, or signing keystores (`.jks`, `.keystore`, `*.pem`).

## Pre-PR Checks

Before opening a pull request, verify that unit tests and the debug build succeed locally (via Android Studio or CLI with Gradle 9.6.0 & JDK 17):

```bash
gradle testDebugUnitTest assembleDebug --stacktrace
```
