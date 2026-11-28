# Git hooks

Включить локальные проверки:

```powershell
git config core.hooksPath .githooks
```

`pre-commit` запускает `secrets`, `sast`, `deps` и статические тесты. Полный шлюз
`gate --run-tests` требует чистого рабочего дерева, поэтому запускается после коммита или в
CI.
