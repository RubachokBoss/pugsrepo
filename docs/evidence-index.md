# Индекс свидетельств ЕК3 — Pugs Support

[Паспорт](../PROJECT.md) · [Запуск и проверки](../README.md) ·
[Реестр](findings-register.md) · [Решение](release-decision.md)

## Кандидат и текущая граница

Область — локальный учебный API с синтетическими данными. Кандидат — commit
`cc754e7459c298e32c725ddfcd49addc94bf3943`; его контур verify/security/stand/dast
успешно выполнен в CI. Первичные артефакты кандидата перечислены ниже отдельно
от сохранённых локальных результатов.

<a id="ci-candidate"></a>
### CI кандидата

[CI 48986764758, attempt 1](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758)
завершён с `conclusion=success`: все четыре jobs — PASS на SHA кандидата.
Go tests, runtime и DAST выполнялись на `linux/amd64`. Образ stand и DAST —
`sha256:55378487575174728a9cae1518449797182305c183d3916617f4b53cbab0bd5b`.

| Artifact | Первичный источник | Подтверждение |
|---|---|---|
| tests | [Артефакт CI](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16622340715), [verify job и журнал Python-тестов](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/job/150671928524) | Format/build/vet/race — PASS; 114 Go-тестов и подтестов, все 19 TestPostgres без пропусков; 23 Python-теста — PASS |
| security | [Артефакт CI](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16621224887) | SAST/SCA/tree — 0; history охватывает 12 коммитов, 544 первичных сигнала разобраны точечно, повторный отчёт — 0; initial/decisions/retest/log сохранены |
| stand | [Артефакт CI](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16622066555) | Health и три HTTP-сценария — PASS; image scan — 0 CVE, SBOM относится к указанному образу |
| app-image | [Артефакт CI](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16621588020) | Образ stand передан в DAST без пересборки; image ID совпадает в run-info stand и dast |
| dast | [Артефакт CI](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16622297704) | Controlled role/state checks и пять ZAP-проходов — PASS; alerts/429 — 0, чтение и запись под A/B/S1/S2 подтверждены |

Run-info четырёх jobs содержат SHA кандидата, версии/область и хеши входов и
отчётов. При актуализации документов контрольные суммы отчётов проверены;
code/build/security inputs совпадают между jobs и с текущими файлами продукта.
DAST ограничен изолированным синтетическим стендом и JSON-телами, активный бюджет —
минута на проход; ограничения сохранены в его run-info. Изменения этих документов
не объявляются частью прежнего CI-прогона. Последующие merge-коммиты не подменяют
проверенный SHA кандидата.

### Исторические локальные результаты

Функциональное ядро и локальный контур также проверены на рабочем снимке поверх
`0c07677509926f5fa2a7a9343bbaae946c41f8ce`. Go tests выполнялись на darwin/arm64
с отдельным PostgreSQL в Docker; runtime и DAST — на linux/arm64.
Локальные stand и DAST использовали один образ:
`sha256:091f672011f80c5b58aa25792077a06e4b185b37df152631ab1e7192111402d4`.
Хеши входов четырёх локальных прогонов совпадают между собой; версия, состояние
рабочего дерева и артефакты зафиксированы в их run-info. После этих прогонов
изменены scripts/security_scan.py и scripts/test_security_scan.py; новые версии
проверены CI кандидата. Локальные отчёты не переименованы в результаты CI.

## Исходные результаты исправлений

Сохранены только первичные данные, необходимые для объяснения исправленных
dependency/base-image/nosniff проблем:

- [Исходный static manifest](evidence/before/static/manifest.json),
  [SCA исходников](evidence/before/static/govulncheck-source.json),
  [binary SCA](evidence/before/static/govulncheck-binary.json).
- [Исходный image manifest](evidence/before/image/manifest.json),
  [vulnerability report](evidence/before/image/trivy-image.json),
  [SBOM того же образа](evidence/before/image/trivy-sbom.json).
- [Исходный DAST manifest](evidence/before/dast/manifest.json),
  [public report](evidence/before/dast/zap-public-sanitized.json),
  [auth A report](evidence/before/dast/zap-A-sanitized.json).
- [Манифест неуспешной проверки активного покрытия](evidence/before/dast-coverage/manifest.json)
  и [первичные счётчики A](evidence/before/dast-coverage/zap-A-coverage.json):
  валидные baseline-записи прошли, но автоматически импортированные ID оставили
  активный проход на 400/404. Это исходный отрицательный результат исправления
  подготовки сканера, не свидетельство успешного DAST кандидата.

Каталог before содержит перечисленные первичные отчёты и исходные манифесты.
Исторические манифесты описывают полные первоначальные прогоны, включая
промежуточные файлы и исходные пути прежних рабочих снимков. Эти пути не являются
командами запуска, зависимостями или дополнительной реализацией текущего продукта.
Первичные исторические данные не переписаны под новые пути/версию.
Состояние после исправлений отражено в after.

## Проверки свойств

| Цепочка | Код/проверка | Фактический результат |
|---|---|---|
| T-01 → SR-01 → D-01 | password salts/cost, PasswordStorage, Sessions, HTTPAPI | Go JSON-журнал проверки; expiry/revoke/token hash, серверная роль |
| T-02/04 → SR-02/04 → D-02 | Lifecycle/ACL/ClaimTransfer/CloseReopen/HTTPAPI | Все роли/пути, отказ без записи, сохранение контекста и отзыв доступа |
| T-03 → SR-03 → D-02 | NotesProjection | Обязательный последовательный CHECK-NOTES: public list/detail/pages/cursors/counts/revision/order |
| T-03 → SR-03 → D-02, повышенный анализ | ConcurrentNoteNoninterference | Отдельные 8 случаев 50/51, notes/read/author-write в обоих snapshot/lock порядках; targeted schedules, не все timing channels |
| T-04/08 → SR-04/08 → D-02/03 | Races/Rollback/CreateAtomic | Actual row-lock wait, оба порядка, pre-commit fault, отсутствие частичной записи |
| T-05–07 → SR-05–07 → D-03 | InputAndDiagnostics, strict JSON/query/Unicode, limiter/hash slots/recovery | SQL как данные; 16384/16385, 30/31,5/6,2/3, безопасные ошибки/логи |

Сохранённый локальный [Go JSON-журнал](evidence/after/verify/go-tests.jsonl) содержит unit и все
19 TestPostgres, включая самостоятельный concurrent experiment; обязательных skip
нет. [Run info](evidence/after/verify/run-info.json) фиксирует версию/среду/source hashes.
Локальные format/build/vet/race прошли. Актуальный набор из 23 Python-тестов
подтверждён CI кандидата по ссылкам выше. Локальный Go-журнал содержит
114 выполненных тестов и подтестов. Конкурентный эксперимент входит в общий Go-прогон
как самостоятельный тест наряду с последовательным CHECK-NOTES.

## Сохранённый локальный контур результатов

| Класс | Первичный результат | Наблюдение |
|---|---|---|
| SAST/secrets/SCA исходников | [Security run info](evidence/after/security/run-info.json), [gosec](evidence/after/security/gosec.json), [tree](evidence/after/security/gitleaks-tree.json), [history](evidence/after/security/gitleaks-history.json), [govulncheck](evidence/after/security/govulncheck-source.json) | Исторический локальный прогон: 8 коммитов, 266 сигналов с точечным разбором, повторный отчёт чистый. Актуальный CI кандидата: 12 коммитов, 544 сигнала, повторный отчёт — 0; источник — отдельный security artifact выше |
| App/image/SBOM | [Stand run info](evidence/after/stand/run-info.json), [health](evidence/after/stand/health.txt), [demo](evidence/after/stand/demo.json), [image report](evidence/after/stand/trivy-image.json), [SBOM](evidence/after/stand/trivy-sbom.json) | Три HTTP-сценария PASS, OS/Go inventory распознаны, CVE 0. Stop/start app+DB сохранил session/card/history и тот же image/volume, runtime privileges проверены |
| DAST | [Run info](evidence/after/dast/run-info.json), [controlled role/state matrix](evidence/after/dast/dast-controlled-coverage.json), [public](evidence/after/dast/zap-public-sanitized.json), [A](evidence/after/dast/zap-A-sanitized.json), [B](evidence/after/dast/zap-B-sanitized.json), [S1](evidence/after/dast/zap-S1-sanitized.json), [S2](evidence/after/dast/zap-S2-sanitized.json) | Пять проходов PASS, alerts/429 — 0. Baseline чтения и записи подтверждены; активные POST messages дают 201 у A/B/S1/S2, POST notes — 201 у S1/S2. Служебные GET не входят в активные счётчики. Область активного ввода — JSON-тела; остальные ограничения в run-info |

Каждый after-каталог содержит run-info с commit и состоянием рабочего дерева,
хешами code/build/security inputs и отчётов, версиями инструментов, конфигурацией,
кодами завершения и image ID для runtime-проверок. Триаж находится в реестре находок.

В CI verify/security/stand независимы; DAST получает один сохранённый stand image
после успеха трёх jobs. SCA в security — source-анализ; Go-компоненты конечного
бинарника проверяются также в image scan. Отдельная evidence job не нужна.
Порядок фиксации версии выпуска и привязки CI описан в [решении](release-decision.md).
