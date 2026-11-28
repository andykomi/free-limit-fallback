# AGENTS.md

## Project

Переносимый комплект для OpenCode 2.x на Windows 10+: настройка OpenAI-совместимого
провайдера и автоматический переход сессии между бесплатной и платной моделями в обе
стороны. Проект следует профилю P2 ГОСТ Р 56939-2024; свидетельства лежат в
`docs/security/`, шлюз — в `tools/gost/`.

## Layout

- `free-limit-fallback.ts` — плагин OpenCode: хуки `retry` и `prompt`, состояние и журнал.
- `free-limit-fallback.routes.json` — пустой шаблон маршрутов и флаг `switchBack`.
- `setup.ps1` — интерактивный мастер: провайдер, ключ, проверка API, маршруты, self-test.
- `install.ps1` — установка плагина и шаблона без настройки провайдера.
- `verify.ps1` — проверка `docs/security/SHA256SUMS`.
- `tests/test_kit.py` — статические контракты поставки.
- `tests/verify-setup.ps1` — проверки PowerShell-сценариев.
- `tests/e2e/` — стенд с реальным OpenCode и локальным stub-провайдером.
- `docs/security/` — политика, требования, архитектура, угрозы, реестр, тесты, ревью,
  организационные политики, карточки сессий.
- `tools/gost/` — встроенный шлюз ГОСТ; не изменять без причины.

## Commands

```powershell
python -m unittest discover -s tests -v
powershell -NoProfile -File tests\verify-setup.ps1
python tests\e2e\run_e2e.py
python tools\gost\gost.py secrets
python tools\gost\gost.py sast
python tools\gost\gost.py deps
python tools\gost\gost.py gate --run-tests
```

## Conventions

- Python 3.11+, только стандартная библиотека. PowerShell 5.1-совместимый синтаксис.
- `setup.ps1`, `verify.ps1` и `tests/verify-setup.ps1` держать в UTF-8 с BOM: Windows
  PowerShell 5.1 иначе неправильно читает кириллицу.
- Не добавлять встроенные маршруты и ключи. Свежая установка не должна знать провайдера.
- Ключ никогда не писать в `opencode.jsonc`, маршруты, состояние, журнал или вывод.
- Новые внешние зависимости не добавлять; действия CI закреплять полным SHA.
- При изменении поверхности атаки обновлять `THREAT-MODEL.md`, `SECURITY-REQUIREMENTS.md`
  и тесты.
- Документы не должны содержать шаблонные заглушки: шлюз блокирует `{{`, `}}`,
  `[ЗАПОЛНИТЬ]`, `TODO:` и `TBD`.
- Перед коммитом запускать `secrets`, `sast`, `deps` и тесты. Полный шлюз требует чистого
  дерева git; запускать после коммита.
