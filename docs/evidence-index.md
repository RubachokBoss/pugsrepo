# Индекс свидетельств ЕК3 — Pugs Support

[Паспорт](../PROJECT.md) · [Запуск и проверки](../README.md) ·
[Реестр](findings-register.md) · [Решение](release-decision.md)

## Кандидат и текущая граница

Только локальный синтетический API без сайта/TLS/production. General пока
untracked/dirty в pugsrepo; HEAD не описывает его содержимое как чистый commit.
После упрощения локальные verify/security/stand/dast фактически повторены.
Go tests исполнялись на host darwin/arm64 с отдельным PostgreSQL в Docker;
runtime/DAST — linux/arm64. Это не GitHub runner linux/amd64. Stand и DAST использовали
один app image ID; code/config hashes четырёх прогонов совпадают. Standalone GitHub
CI и фиксация кандидата командой ещё не выполнены. Отсутствие результата — не PASS.

## Исходные результаты исправлений

Сохранены только первичные данные, необходимые для объяснения исправленных
dependency/base-image/nosniff проблем:

- [Исходный static manifest](evidence/before/static/manifest.json),
  [source SCA](evidence/before/static/govulncheck-source.json),
  [binary SCA](evidence/before/static/govulncheck-binary.json).
- [Исходный image manifest](evidence/before/image/manifest.json),
  [vulnerability report](evidence/before/image/trivy-image.json),
  [SBOM того же образа](evidence/before/image/trivy-sbom.json).
- [Исходный DAST manifest](evidence/before/dast/manifest.json),
  [public report](evidence/before/dast/zap-public-sanitized.json),
  [auth A report](evidence/before/dast/zap-A-sanitized.json).

Эти файлы перенесены без изменения байтов и старой идентичности. Манифесты —
полная историческая запись исходных прогонов; в публикуемом сокращённом before
сохранены перечисленные отчёты, не все stdout/stderr и промежуточные outputs,
перечисленные в исходной записи. Это не результат текущего кандидата.

## Проверки свойств

| Цепочка | Код/проверка | Фактический результат |
|---|---|---|
| T-01 → SR-01 → D-01 | password salts/cost, PasswordStorage, Sessions, HTTPAPI | Go JSON-журнал проверки; expiry/revoke/token hash, серверная роль |
| T-02/04 → SR-02/04 → D-02 | Lifecycle/ACL/ClaimTransfer/CloseReopen/HTTPAPI | Все роли/пути, отказ без записи, сохранение контекста и отзыв доступа |
| T-03 → SR-03 → D-02 | NotesProjection | Обязательный последовательный CHECK-NOTES: public list/detail/pages/cursors/counts/revision/order |
| T-03 → SR-03 → D-02, повышенный анализ | ConcurrentNoteNoninterference | Отдельные 8 случаев 50/51, notes/read/author-write в обоих snapshot/lock порядках; targeted schedules, не все timing channels |
| T-04/08 → SR-04/08 → D-02/03 | Races/Rollback/CreateAtomic | Actual row-lock wait, оба порядка, pre-commit fault, отсутствие частичной записи |
| T-05–07 → SR-05–07 → D-03 | InputAndDiagnostics, strict JSON/query/Unicode, limiter/hash slots/recovery | SQL как данные; 16384/16385, 30/31,5/6,2/3, безопасные ошибки/логи |

Текущий [Go JSON-журнал](evidence/after/verify/go-tests.jsonl) содержит unit и все
19 TestPostgres, включая самостоятельный concurrent experiment; обязательных skip
нет. [Run info](evidence/after/verify/run-info.json) фиксирует версию/среду/source hashes.
Format/build/vet/race прошли; повторного отдельного запуска неизменённого experiment
ради новой записи не делалось. Предыдущие 33 результата удалены после реальных замен.

## Новый контур результатов

| Класс | Первичный результат | Наблюдение |
|---|---|---|
| SAST/secrets/source SCA | [Security run info](evidence/after/security/run-info.json), [gosec](evidence/after/security/gosec.json), [tree](evidence/after/security/gitleaks-tree.json), [history](evidence/after/security/gitleaks-history.json), [govulncheck](evidence/after/security/govulncheck-source.json) | Полные локальные запуски без находок; available scoped product history пока 0 commits, не выдуманная история |
| App/image/SBOM | [Stand run info](evidence/after/stand/run-info.json), [health](evidence/after/stand/health.txt), [demo](evidence/after/stand/demo.json), [image report](evidence/after/stand/trivy-image.json), [SBOM](evidence/after/stand/trivy-sbom.json) | Три HTTP-сценария PASS, OS/Go inventory распознаны, CVE 0. Stop/start app+DB сохранил session/card/history и тот же image/volume, runtime privileges проверены |
| DAST | [Run info](evidence/after/dast/run-info.json), [controlled role/state matrix](evidence/after/dast/dast-controlled-coverage.json), [public](evidence/after/dast/zap-public-sanitized.json), [A](evidence/after/dast/zap-A-sanitized.json), [B](evidence/after/dast/zap-B-sanitized.json), [S1](evidence/after/dast/zap-S1-sanitized.json), [S2](evidence/after/dast/zap-S2-sanitized.json) | Пять проходов PASS, alerts 0, auth не 401-only, 429 не наблюдалось; raw originals закрыты, scope/budget/ограничения в run info |

Каждый after-каталог имеет run-info: commit/dirty state, hashes именно code/build/
security inputs, tool versions/configuration, exit/status и для runtime — image ID.
Это не криптографическое заверение всего submission tree. Нет per-command пустых
stderr, checker PASS, baseline-аудита или дублирующих findings JSON. Триаж — в Markdown.

В CI verify/security/stand независимы; DAST получает один сохранённый stand image
после успеха трёх jobs. SCA в security — source-анализ; Go-компоненты конечного
бинарника проверяются также в image scan. Отдельная evidence job не нужна.
Actual GitHub run/attempt/commit пока не предоставлены. [Отказ](release-decision.md).

Индивидуальные вклады M1–M3 и человеческая проверка ИИ не подтверждаются самим
запуском скрипта. Журналы агентом не меняются; URL+полный commit/tag ek3 за 48 часов
до защиты и доступность материалов обеспечиваются командой.
