# Вклад участников

[Паспорт](PROJECT.md) · [Использование ИИ](AI_USAGE.md)

Распределение относится ко всему Pugs Support по теме 6 «Обращения в техническую
поддержку»: от концепции и проектных решений до реализации, автоматизированных
проверок и решения о выпуске. Каждый участник сопровождает свои цепочки T/SR/D
на всём протяжении работы над продуктом.

## Сводное распределение

| Участник | Область | Цепочки и автоматизированные проверки |
| --- | --- | --- |
| M1 | Идентификация, секреты, серверная основа и состав поставки | T-01 → SR-01 → D-01; SAST, поиск секретов, SCA, сканирование образа и SBOM |
| M2 | Чтение обращений, внутренние заметки и покрытие API | T-02/03 → SR-02/03 → D-02; CHECK-ACL, CHECK-NOTES и аутентифицированный DAST |
| M3 | Полномочия изменений, переходы и безопасная обработка | T-04 → SR-04 → D-02; T-05–08 → SR-05–08 → D-03; DB/race/rollback, сборка и конфигурация CI |

D-02 остаётся общим решением: M2 рассматривает чтение и публичную проекцию,
M3 — актуальные полномочия при записи, переходы и конкурентность. Совместные
файлы допустимы, но личная проверка каждого должна быть различима.

<a id="m1"></a>
<a id="ek3-m1"></a>
## M1 — идентификация, серверная основа и состав поставки

| Результат | Конкретный вклад и проверка | Проверяемый след |
| --- | --- | --- |
| T-01 → SR-01 → D-01: серверная идентичность и отзывная сессия | Проработал подмену и захват идентичности, серверное установление актора и отзывную сессию; сверил цепочку с предметными сценариями. Для реализованного механизма область личной сверки — нормализация логина, Argon2id и случайные соли, хеш токена, expiry/revoke, отказы для неверных credentials и подмены роли, отсутствие исходных секретов в хранилище и диагностике | [T-01](docs/threat-model.md#t-01), [SR-01](docs/security-requirements.md#sr-01), [D-01](docs/design-decisions.md#d-01), [пароли](internal/auth/password.go), [сессии](internal/store/postgres/sessions.go), [PasswordStorage](internal/store/postgres/password_integration_test.go), [Sessions](internal/store/postgres/sessions_integration_test.go), [HTTPAPI](internal/httpapi/api_integration_test.go) |
| Серверная основа и проверочные сценарии | Подготовил с помощью ChatGPT сервер, handler, контрактные тесты, smoke и структурный checker; инициировал разработку основы и её ревью. Лично просмотрел GET/HEAD, отказы 404/405, ошибки запуска, сигналы/shutdown и ограничения логов; сопоставил тесты с handler, разобрал скрипты и выполнил перечисленные ниже проверки | [Сервер](cmd/server/main.go), [handler](internal/httpapi/handler.go), [тесты](internal/httpapi/handler_test.go), [smoke](scripts/smoke.py), [учёт помощи ИИ](AI_USAGE.md#ai-server) |
| Автоматизированный анализ кода, секретов и компонентов | Сверка области gosec/Gitleaks/govulncheck и закреплённых версий инструментов; разбор применимости исходных сигналов и повторных отчётов. Сопоставление Trivy и CycloneDX с точным запущенным образом: наличие компонента не равно достижимой атаке, SBOM не заменяет отчёт об уязвимостях | [Runner](scripts/security_scan.py), [версии инструментов](security/tools.lock.json), [Dockerfile](Dockerfile), [исходные сигналы и решения](docs/findings-register.md#исходные-сигналы), [source SCA](docs/evidence/after/security/govulncheck-source.json), [image report](docs/evidence/after/stand/trivy-image.json), [SBOM](docs/evidence/after/stand/trivy-sbom.json) |
| Происхождение результатов проверки | Сопоставление source hashes, image ID, конфигурации и результатов. Отдельная проверка ограничений Gitleaks history: текущий manifest фиксирует `scoped_commits=0`, поэтому чистый отчёт не подтверждает проверку ещё не опубликованной истории продукта | [Static run-info](docs/evidence/after/security/run-info.json), [stand run-info](docs/evidence/after/stand/run-info.json), [индекс](docs/evidence-index.md), [G-PROVENANCE](docs/release-decision.md#критерий) |

**Зафиксированные личные проверки серверной основы M1:**

- Запуск сервера и запрос `/healthz`: HTTP 200, `status=ok`.
- `python3 scripts/smoke.py` на работающем сервере: успешно; после остановки — ожидаемый exit 1.
- После Ctrl+C сервер больше не слушает порт; SIGINT и SIGTERM для собранного бинарника — штатный exit 0.
- `go build ./...`, `go test ./...`, `go test -race ./...`, `go vet ./...`: успешно; `gofmt -l cmd internal` — без вывода.
- Исторический `python3 scripts/check_docs.py`: PASS. Checker проверял структуру четырёх документов; в текущий комплект он не входит.

Эти запуски относятся к health-only основе, не подтверждают предметные SR и не
заменяют личную проверку текущего API. Ссылки на код ведут к текущим файлам.

<a id="m2"></a>
<a id="ek3-m2"></a>
## M2 — объектный доступ и внутренняя переписка

| Результат | Конкретный вклад и проверка | Проверяемый след |
| --- | --- | --- |
| T-02 → SR-02 → D-02: CHECK-ACL | Проработал доступ автора, текущего ответственного, постороннего пользователя и другого специалиста. Подготовил ACL-01–09 и сверил правила списков, деталей и истории со сценариями. Область проверки реализации — применение одной политики ко всем путям, запрет ответа до принятия и прекращение доступа прежнего ответственного после передачи | [Матрица ACL](PROJECT.md#access-policy), [T-02](docs/threat-model.md#t-02), [SR-02](docs/security-requirements.md#sr-02), [D-02](docs/design-decisions.md#d-02), [policy](internal/support/policy.go), [выборки](internal/store/postgres/reads.go), [ACL tests](internal/store/postgres/lifecycle_integration_test.go) |
| T-03 → SR-03 → D-02: CHECK-NOTES и разделение представлений | Проработал запрет раскрытия внутренних частей законному автору обращения. Лично разобрал контрпример недостаточности ownership и сравнил фильтрацию общей истории с отдельными представлениями, их компромиссы и условие пересмотра D-02. Для реализации проверяются текст и метаданные заметки, публичные counts/cursors/revision, порядок и границы страниц, отсутствие лишнего 409 следующей записи автора | [Контрпример](docs/threat-model.md#counterexample), [SR-03](docs/security-requirements.md#sr-03), [альтернативы и CHECK-NOTES](docs/design-decisions.md#d-02), [NotesProjection](internal/store/postgres/notes_integration_test.go) |
| Аутентифицированные проверки API | Разбор изолированного ZAP-стенда, public/A/B/S1/S2 passes и controlled scenarios. Сопоставление покрытия с разрешёнными и запрещёнными действиями и состоянием после отказов; проверка pacing без отключения лимитов и удаления секретов из публикуемых отчётов. Проход с одними 401 не считается аутентифицированным покрытием | [DAST runner](scripts/dast.py), [план ZAP](security/zap.yaml), [auth script](security/zap_auth.js), [controlled scenarios](scripts/dast_probe.py), [coverage](docs/evidence/after/dast/dast-controlled-coverage.json), [DAST run-info](docs/evidence/after/dast/run-info.json) |
| Достаточность свидетельств о конфиденциальности | Развитие контрпримера: стабильные последовательные ответы ещё не исключают утечку при конкурентном чтении или записи. Область личного разбора эксперимента — публичные страницы на границе 50/51 записей, несколько notes, отсутствие пропусков, дублей и лишних конфликтов в проверенных порядках | [Контрпример](docs/threat-model.md#counterexample), [конкурентный эксперимент](internal/store/postgres/concurrent_notes_integration_test.go), [JSON-журнал тестов](docs/evidence/after/verify/go-tests.jsonl), [интерпретация и ограничения](docs/findings-register.md#дополнительный-анализ-достаточности) |

<a id="m3"></a>
<a id="ek3-m3"></a>
## M3 — целостность изменений и воспроизводимость

| Результат | Конкретный вклад и проверка | Проверяемый след |
| --- | --- | --- |
| T-04 → SR-04 → D-02: CHECK-FSM / CHECK-TRANSFER | Проработал серверные поля, принятие, передачу, закрытие и повторное открытие; подготовил TR-01–07 и ограничения полномочий, сверил отказы без изменения данных. Область проверки реализации — допустимые переходы и повторная проверка текущих полномочий, состояния и версии под row lock | [Переходы](PROJECT.md#state-transitions), [T-04](docs/threat-model.md#t-04), [SR-04](docs/security-requirements.md#sr-04), [D-02](docs/design-decisions.md#d-02), [операции](internal/support/writes.go), [тесты переходов](internal/store/postgres/transitions_integration_test.go) |
| T-05/06/07 → SR-05/06/07 → D-03: ввод, лимиты и диагностика | Проработал параметризованный ввод, строгий DTO, лимиты объёма и частоты, безопасные ошибки и журналы; сверил требования, ограничения и ожидаемые отказы. Для реализованного пути проверки охватывают SQL как данные, границы тела и полей, частоту и Argon2 slots, отсутствие секретов и содержимого переписки в ошибках/логах; таймауты сами по себе не подтверждают эти свойства | [D-03 и связанные T/SR](docs/design-decisions.md#d-03), [строгий JSON](internal/httpapi/json.go), [тесты ввода](internal/httpapi/json_test.go), [лимиты](internal/ratelimit/limiter.go), [InputAndDiagnostics](internal/store/postgres/rollback_integration_test.go) |
| T-08 → SR-08 → D-03; конкурентные операции D-02 | Проработал атомарность, откат при сбое и защиту от потерянных изменений; описал гонки принятия, заметки с передачей и закрытия с передачей, сверил допустимые исходы. Для реализации проверяются состояние всех затронутых таблиц после отказа и pre-commit fault, отсутствие частичной записи и потерянного обновления, оба управляемых порядка операций | [T-08](docs/threat-model.md#t-08), [SR-08](docs/security-requirements.md#sr-08), [RACE-01–03](docs/design-decisions.md#policy-races), [транзакции](internal/store/postgres/tickets.go), [rollback](internal/store/postgres/rollback_integration_test.go) |
| Автоматизированные DB/race-проверки и сборка | Разбор harness с отдельной test DB, RACE-01–03 и JSON-событий Go tests; обязательные PostgreSQL-тесты не должны подменяться skip. Сверка host-runner команд README и jobs verify/security/stand/dast. Подготовленный вложенный workflow не равен выполненному GitHub CI | [Test harness](internal/testutil/postgres.go), [RACE-01–03](internal/store/postgres/races_integration_test.go), [локальные команды](README.md#go-тесты-на-хосте-postgresql-в-docker), [CI](.github/workflows/ci.yml), [результаты Go tests](docs/evidence/after/verify/go-tests.jsonl), [verify run-info](docs/evidence/after/verify/run-info.json) |
| Управляемая конкурентность внутренних и публичных записей | Разбор барьеров snapshot/row lock и подтверждения реального ожидания блокировки PostgreSQL. Сопоставление обоих порядков note/author-write: публичное событие может сделать версию заметки устаревшей, но одна внутренняя заметка не должна создавать 409 автору. Вывод ограничен проверенными порядками операций | [ConcurrentNoteNoninterference](internal/store/postgres/concurrent_notes_integration_test.go), [управление порядком операций](internal/store/postgres/races_integration_test.go), [вывод и предел проверки](docs/findings-register.md#дополнительный-анализ-достаточности) |

## Совместный анализ риска и решения о выпуске

В [сравнении вариантов HTTP Bearer](docs/findings-register.md#сравнение-обработки-риска-http-bearer)
области разделены так: M1 — почему хеши паролей/токенов не защищают перехваченный
действующий Bearer; M2 — фактическая область DAST и пределы сетевой изоляции;
M3 — связь вариантов с блокирующими условиями и триггерами пересмотра решения.
Для дополнительного анализа CHECK-NOTES область M1 — достаточность сравниваемых
публичных наблюдений, M2 — отсутствие прямой и косвенной утечки, M3 — порядок
конкурентных операций. Личное участие каждого в обоих анализах также требует
подтверждения; наличие общего текста не означает подтверждённого вклада всех.

