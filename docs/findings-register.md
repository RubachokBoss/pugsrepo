# Находки и решения — Pugs Support

[Индекс](evidence-index.md) · [Решение](release-decision.md) · [Повторение](../README.md)

## Исходные сигналы

До исправлений использовались Go 1.27.4, x/crypto 0.58.0 и Debian slim. Источники:
[source SCA](evidence/before/static/govulncheck-source.json),
[binary SCA](evidence/before/static/govulncheck-binary.json),
[image report](evidence/before/image/trivy-image.json) и
[SBOM](evidence/before/image/trivy-sbom.json),
[public](evidence/before/dast/zap-public-sanitized.json)/[auth A](evidence/before/dast/zap-A-sanitized.json) DAST.
Старая версия, конфигурация и hashes сохранены в исходных manifests рядом с ними.

| Сигнал | Применимость/достижимость | Действие/статус |
|---|---|---|
| GO-2026-7038, JSON unused-error allocation | JSON реально декодируется в HTTP/pgx, source symbol trace. Body limit ограничивает ввод, не устраняет дефект библиотеки | Go обновлён до 1.27.5; локальные регрессионные тесты, source SCA и повторная проверка образа прошли |
| GO-2026-7037/7039, media/multipart | Уязвимый multipart path source-анализом не достигнут, API не использует multipart/form parsing | Убрана vulnerable stdlib версией 1.27.5, не blanket ignore |
| GO-2026-7049/7051, proxy/IDNA client | Source graph включает supportctl health client; target фиксирован loopback, нет бизнес-HTTP proxy/attacker-controlled outbound hostname | Go 1.27.5; статический путь не равен выполнению всех условий CVE |
| GO-2026-7052, ReverseProxy trailers | ReverseProxy не создаётся кодом продукта, binary/library graph шире текущего workflow | Go 1.27.5, не объявлено воспроизведённой reverse-proxy атакой |
| GO-2026-5932, x/crypto | Advisory про unmaintained OpenPGP, не Argon2id. Source match module-only, OpenPGP/SSH не используются | Совместимое обновление до 0.60.0; Argon2 64 MiB/3/1 и сохранённые verifier не менялись |
| OS inventory Debian slim | 236 initial component/version signals в Trivy включая Go — не 236 доказанных HTTP exploits. CGO=0 app не вызывает внешние utilities/native libraries, но лишние пакеты увеличивают post-compromise поверхность | Pinned distroless static Debian 13 без shell/package manager; повторный image scan/SBOM, не игнорирование всех HIGH |
| ZAP 10021, nosniff отсутствует | Public/auth reports подтвердили отсутствие X-Content-Type-Options. JSON API без UI/CORS: browser hardening, не доказанный ACL bypass | Добавлен nosniff без изменения health JSON/ACL; HTTP regression и повторный ZAP |

GO/CVE aliases и одинаковые сигналы двух binaries/actor passes относятся к одному
решению. OS CVE с несколькими пакетами различается по объекту/версии. OSV без
`finding` — каталог базы, не находка приложения.

Сохранённые локальные [SCA исходников](evidence/after/security/govulncheck-source.json) и
[image report](evidence/after/stand/trivy-image.json) чистые; SAST/Gitleaks — 0,
пять [DAST-проходов](evidence/after/dast/run-info.json) без alerts/429, HTTP regression
и native host Go integration/race прошли. Точные версии/source hashes/image ID
находятся в run-info каждого after-каталога. Старые reports не переименованы под
новую версию. Локальные команды сборки и проверок соответствуют конфигурации CI.

Актуальный кандидат — `cc754e7459c298e32c725ddfcd49addc94bf3943`.
[CI 48986764758, attempt 1](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758)
завершил verify/security/stand/dast успешно. В verify прошли 23 Python-теста,
114 Go-тестов и подтестов, включая все 19 TestPostgres с `-race` без пропусков.
SAST/SCA/tree, повторный secrets history, image scan и пять DAST-проходов — без
необработанных находок. [Первичные артефакты и область](evidence-index.md#ci-candidate)
относятся к CI-образу `linux/amd64`, а не к историческому локальному образу.

## Секреты и false positives

Предыдущий Gitleaks выявлял Sourcegraph-token сигналы на публичных fix-commit URLs
в OSV JSON. Проверялась полная строка: официальный Go/jackc repository, 40 hex SHA,
нет query/userinfo/credentials. Только конкретные fingerprints с контрольными суммами файла и строки
исключались в повторном запуске; initial redacted report и основания сохранялись.
Новый сигнал не отклоняется лишь по низкому severity или неудобству исправления.

Tree scan исключает generated reports из области;
полная доступная product history при этом не исключается. Если там повторится
доказанный public-URL false positive, сохраняются initial/decision/retest файлы.

Повторный локальный анализ корневого продукта охватил 8 коммитов доступной истории.
Первоначально получены 266 сигналов: 32 SHA-256 исходников в run-info и 234 публичных
fix-commit URLs. Это не 266 уязвимостей продукта. Для каждого хеша проверены поле `source_sha256` и совпадение
с байтами файла в том же историческом коммите. Для URL разрешён только точный
официальный commit-путь без query, userinfo или дополнительных данных.
Сохранены [первичный отчёт](evidence/after/security/gitleaks-history-initial.json),
[266 точечных доказательств](evidence/after/security/gitleaks-history-decisions.json),
[повторный отчёт](evidence/after/security/gitleaks-history.json) и журнал запуска.
Повторный полный анализ дал 0 необработанных сигналов. Остальные сигналы
сохраняют блокирующий статус; исключений целых правил или каталогов истории нет.
Регрессионные проверки этих правил выполняются в security job до сканирования.

### Актуальная повторная проверка в CI кандидата

[Security artifact](https://github.com/RubachokBoss/pugsrepo/actions/runs/48986764758/artifacts/16621224887)
на SHA кандидата охватывает **12 коммитов** доступной истории продукта,
`shallow=false`. Первоначально получены **544 сигнала**, а не 266:

- 43 записи `source_sha256` автоматически сверены с байтами исходников в
  проверяемом историческом коммите;
- один исторический checksum `security/zap_auth.js` разобран вручную: прежние
  байты отсутствуют в Git, поэтому автоматическое доказательство не заявляется.
  Решение в `security/secret-scan-decisions.json` ограничено точным fingerprint,
  хешами файла и строки;
- 234 сигнала относятся к точным публичным fix-commit URLs;
- 266 сигналов относятся к полям `Commit` в redacted Gitleaks-отчётах: проверены
  структура отчёта и существование соответствующего Git commit object.

Все 544 решения сохранены в `gitleaks-history-decisions.json` рядом с первичным
`gitleaks-history-initial.json`, журналом и повторным `gitleaks-history.json`.
Повторный запуск — exit 0, **0 необработанных сигналов**. Новые сигналы не получают
исключение лишь по сходству с хешем; прежние локальные 8/266 остаются историческим
результатом, а не счётчиками кандидата. Контрольные суммы CI-отчётов проверены по
run-info; 23 Python-регрессионных теста подтверждены журналом verify job.

## Дополнительный анализ достаточности

H1 «нет текста note — нет утечки» недостаточна: counters/cursors/revision могут
раскрыть внутреннее событие. Обязательный последовательный CHECK-NOTES сравнивает
list/detail/public pages/order/counts/revision; old public revision автора пригодна
после note. Его успех не доказывает конкурентную неразличимость.

H2: общий скрытый счётчик или несогласованный snapshot проявится при пересечении
операций. Отдельный TestPostgresConcurrentNoteNoninterference пересекает note/read
и note/author-write в обоих snapshot/row-lock порядках, 50/51 записей и три notes.
В текущем [Go-прогоне](evidence/after/verify/go-tests.jsonl)
восемь случаев прошли: нет лишнего 409 автору, пропусков/дублей/public cursor drift;
только note со старой revision после public write может закономерно получить 409.

Вывод ограничен проверенными schedules, не всеми timing channels/будущими API.
Критерий усилен: самостоятельный experiment остаётся в Go suite наряду с CHECK-NOTES;
повтор нужен при изменениях DTO/history/version/transaction semantics. Эксперимент
расширяет покрытие конкурентных операций по сравнению с последовательным CHECK-NOTES.

## Сравнение обработки риска HTTP Bearer

Перехваченный действующий Bearer пригоден до expiry/revoke; password hashing
и token hash в БД не защищают передачу по HTTP.

| Вариант | Эффект/основания | Остаток и цена |
|---|---|---|
| A: доверенный локальный синтетический стенд — выбран | [Stand](evidence/after/stand/run-info.json): измерены loopback app, отсутствие runtime DB host-port, user/read-only и runtime privileges. [DAST](evidence/after/dast/run-info.json): inspect Internal/host bindings/image, отдельная синтетическая DB/аккаунты | Низкая стоимость; проверенная область ограничена конфигурацией Docker на доверенном хосте. Ingress bridge допускает egress |
| B: внешний доступ через TLS | Для этого варианта требуются сертификаты, отсутствие обходного HTTP, trusted proxy/source policy, пересмотр limiter/session lifecycle и backup/restore. Эти условия проверяются до открытия внешнего доступа | Выше стоимость инфраструктуры и сопровождения секретов. TLS защищает транспорт, но не устраняет endpoint compromise, ACL bugs или распределённый перебор |
| C: отказ от использования вне согласованной области | Применяется при нарушении блокирующего условия, работе в недоверенной сети, с реальными данными или публичным портом без нового допуска | Работа в расширенной области прекращается до проверки новых условий |

Для локального учебного использования выбран вариант A. Публичный порт, реальные
данные, недоверенная сеть или нарушение допущений хоста требуют перехода к C до
пересмотра области и проверки условий варианта B.

M1 сопровождает анализ защиты Bearer и секретов, M2 — область DAST и сетевой
конфигурации, M3 — связь мер с условиями допуска. Пересмотр выполняется до
расширения области использования и при изменении образа или конфигурации.
