## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Refactor / Code quality (`refactor:`)
- [ ] Documentation (`docs:`)
- [ ] Build / CI / Chore (`chore:`)

## Testing Performed

<!-- Describe the unit tests, instrumented tests, or manual device checks you ran. -->
- [ ] `gradle testDebugUnitTest`
- [ ] `gradle assembleDebug`

## Checklist

- [ ] Unit tests pass and new behavior is covered where applicable
- [ ] No secrets, credentials, keystores, or `local.properties` files are committed
- [ ] Code follows project Kotlin style and keeps networking off the main thread (`Dispatchers.IO`)
- [ ] Changes preserve responsible-use guardrails (read-only discovery & safe concurrency)
