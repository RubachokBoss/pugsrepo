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
| GO-2026-7038, JSON unused-error allocation | JSON реально декодируется в HTTP/pgx, source symbol trace. Body limit ограничивает ввод, не устраняет дефект библиотеки | Go обновлён до 1.27.5, regression/source/image retest нужны для новой организации CI |
| GO-2026-7037/7039, media/multipart | Уязвимый multipart path source-анализом не достигнут, API не использует multipart/form parsing | Убрана vulnerable stdlib версией 1.27.5, не blanket ignore |
| GO-2026-7049/7051, proxy/IDNA client | Source graph включает supportctl health client; target фиксирован loopback, нет бизнес-HTTP proxy/attacker-controlled outbound hostname | Go 1.27.5; статический путь не равен выполнению всех условий CVE |
| GO-2026-7052, ReverseProxy trailers | ReverseProxy не создаётся кодом продукта, binary/library graph шире текущего workflow | Go 1.27.5, не объявлено воспроизведённой reverse-proxy атакой |
| GO-2026-5932, x/crypto | Advisory про unmaintained OpenPGP, не Argon2id. Source match module-only, OpenPGP/SSH не используются | Совместимое обновление до 0.60.0; Argon2 64 MiB/3/1 и сохранённые verifier не менялись |
| OS inventory Debian slim | 236 initial component/version signals в Trivy включая Go — не 236 доказанных HTTP exploits. CGO=0 app не вызывает внешние utilities/native libraries, но лишние пакеты увеличивают post-compromise поверхность | Pinned distroless static Debian 13 без shell/package manager; повторный image scan/SBOM, не игнорирование всех HIGH |
| ZAP 10021, nosniff отсутствует | Public/auth reports подтвердили отсутствие X-Content-Type-Options. JSON API без UI/CORS: browser hardening, не доказанный ACL bypass | Добавлен nosniff без изменения health JSON/ACL; HTTP regression и повторный ZAP |

GO/CVE aliases и одинаковые сигналы двух binaries/actor passes относятся к одному
решению. OS CVE с несколькими пакетами различается по объекту/версии. OSV без
`finding` — каталог базы, не находка приложения.

Новые [source SCA](evidence/after/security/govulncheck-source.json) и
[image report](evidence/after/stand/trivy-image.json) чистые; SAST/Gitleaks — 0,
пять [DAST-проходов](evidence/after/dast/run-info.json) без alerts/429, HTTP regression
и native host Go integration/race прошли. Точные версии/source hashes/image ID
находятся в run-info каждого after-каталога. Старые reports не переименованы под
новую версию. Новая CI-организация локально повторена, но actual GitHub CI не выполнен.

## Секреты и false positives

Предыдущий Gitleaks выявлял Sourcegraph-token сигналы на публичных fix-commit URLs
в OSV JSON. Проверялась полная строка: официальный Go/jackc repository, 40 hex SHA,
нет query/userinfo/credentials. Только конкретные fingerprints с source/line hashes
исключались в повторном запуске; initial redacted report и основания сохранялись.
Новый сигнал не отклоняется лишь по низкому severity или неудобству исправления.

Новый tree scan исключает generated reports из области, как KozyrniyTUZ;
полная доступная product history при этом не исключается. Если там повторится
доказанный public-URL false positive, сохраняются initial/decision/retest файлы.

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
повтор нужен при изменениях DTO/history/version/transaction semantics. Это не
искусственная уязвимость и не гарантия повышенной оценки или личного вклада.

## Сравнение обработки риска HTTP Bearer

Перехваченный действующий Bearer пригоден до expiry/revoke; password hashing
и token hash в БД не защищают передачу по HTTP.

| Вариант | Эффект/основания | Остаток и цена |
|---|---|---|
| A: доверенный локальный синтетический стенд | [Stand](evidence/after/stand/run-info.json): измерены loopback app, отсутствие runtime DB host-port, user/read-only и runtime privileges. [DAST](evidence/after/dast/run-info.json): inspect Internal/host bindings/image, отдельная созданная нами синтетическая DB/аккаунты | Низкая стоимость, но ingress bridge допускает egress. Это не доказательство всех L2/host/Docker свойств; внешний untrusted probe не выполнен |
| B: подготовленный внешний защищённый доступ | Не реализован. Проверяемые предположения: TLS/certificates, отсутствие обходного HTTP, trusted proxy/source policy, пересмотр limiter/session lifecycle и backup/restore | Выше стоимость инфраструктуры/секретов. TLS не устраняет endpoint compromise, ACL bugs или распределённый перебор; эффект не измерен |
| C: отказ | Применим при неподтверждённом blocking gate, чужой сети/клиенте, реальных данных или публичном порте | Нет демонстрации вне безопасной границы, но и фиктивного принятия риска |

Инженерная граница — A, не разрешение выпуска. Публичный порт, реальные данные,
недоверенный клиент/network или нарушение assumptions хоста переводят решение
в C до согласования нового scope и проверки B/нового решения. Обе альтернативы
реализовывать не требуется. Человек не принял residual/владельца/срок; условный
выпуск не заявляется. Повышенный анализ не заменяет CI, зафиксированный кандидат
или человеческую проверку ИИ.
