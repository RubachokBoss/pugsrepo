# Pugs Support

Учебный HTTP API обращений в техническую поддержку, без frontend. Пользователь
создаёт обращение и ведёт публичную переписку; ответственный специалист работает
также с отдельными внутренними заметками, может передать обращение или закрыть его.

- [Паспорт: граница, сценарии, роли, ACL/TR и данные](PROJECT.md)
- [Контракт HTTP API](api/openapi.yaml)
- [SR](docs/security-requirements.md), [угрозы/архитектура](docs/threat-model.md#architecture), [решения](docs/design-decisions.md)
- [Свидетельства](docs/evidence-index.md), [находки](docs/findings-register.md), [решение о выпуске](docs/release-decision.md)
- [Вклад](CONTRIBUTIONS.md), [использование ИИ](AI_USAGE.md)

## Среда и область

Все команды выполняются из корня репозитория — единственной реализации продукта.
Входы продукта: `cmd/`, `internal/`, `api/`, `scripts/`, `security/`, `docs/`,
`.github/` и корневые файлы конфигурации/документации. Состав проверок закреплён
в `scripts/product_scope.py`; посторонние материалы рабочего каталога не используются.
Выполняйте команды из корня репозитория, где находится `compose.yaml`.
Нужны Docker Desktop/Engine с Compose v2, Go 1.27.5, Python 3.13, C compiler для
`go test -race`, сеть для первоначальной загрузки pinned образов/анализаторов.
Для DAST нужен PyYAML 6.0.3; остальные Python-сценарии используют stdlib.
Версии native-анализаторов и image digests находятся в `security/tools.lock.json`.

Только доверенный локальный хост и синтетические данные. Нет TLS/production,
регистрации и admin API. Не менять target на чужой адрес и не останавливать чужой
процесс при занятом порте. `.local/` не входит в Git/образ; пароли/токены/дампы
и исходные request-bearing ZAP reports не публикуются.

## Запуск приложения

```sh
docker version
docker compose version
python3 scripts/prepare_stand.py --provision
python3 scripts/smoke.py
python3 scripts/demo.py
```

Ожидается db/app healthy, migrate exit 0, smoke PASS, demo JSON `status=passed`
и `scenarios=3`. Приложение доступно на **http://127.0.0.1:8080**; health —
`GET/HEAD /healthz`, только JSON `{"status":"ok"}` / HEAD без тела. Это liveness,
не проверка БД или всех свойств безопасности. API — `/api/v1` с Bearer sessions.

Подготовка создаёт случайные `.local/compose.env` и `.local/credentials.json`
mode 0600. A/B — user, S1/S2 — specialist. Повтор не меняет существующие пароли
и роли: различие вызывает отказ. Сначала миграция под setup role, затем app
работает под runtime DML role без DDL/superuser. Runtime image non-root/read-only,
входной порт loopback-only, runtime PostgreSQL без host-порта.

Если стандартные порты или имя Compose уже заняты другим стендом, не трогайте его.
Для независимого экземпляра задайте параметры **до подготовки** и используйте их
для всех последующих команд в том же терминале:

```sh
export COMPOSE_PROJECT_NAME=pugs-root-check
export PUGS_APP_IMAGE=pugs-support-root:local
export PUGS_APP_PORT=18080 PUGS_TEST_PORT=15433
export PUGS_BASE_URL=http://127.0.0.1:18080
```

Имена контейнеров и volumes изолируются Compose-проектом, host bindings остаются
loopback-only. Параметры выбранного стенда фиксируются в runtime run-info.

Если образ уже получен как CI artifact, загрузить и использовать его без пересборки:

```sh
docker image load --input .local/runtime-image.tar
python3 scripts/prepare_stand.py --provision --reuse-image
```

Прямой `go run ./cmd/server` требует `PUGS_DATABASE_URL` с runtime privileges;
без него или при неверной схеме/привилегиях сервер безопасно отказывает в запуске.

## Go-тесты на хосте, PostgreSQL в Docker

Тестовый Go SDK не запакован в отдельный Dockerfile. Локально Go работает на
компьютере, в CI — непосредственно на GitHub runner. Для локальной отдельной БД:

```sh
python3 scripts/prepare_stand.py --test
```

Это поднимает профиль `test`, только PostgreSQL на **127.0.0.1:5433**, и пишет
закрытый `.local/test.env`. Он не перенаправляет тесты в runtime-БД. Имя тестовой
БД заканчивается `_test`; fixtures создают уникальные схемы и чистят только своё.

Пример для Bash, без вывода секретов:

```sh
(
  set -euo pipefail
  set -a
  . .local/test.env
  set +a
  export GOSUMDB=sum.golang.org CGO_ENABLED=1
  python3 scripts/capture_evidence.py verify --start
  trap 's=$?; if [ "$s" = 0 ]; then state=success; else state=failure; fi; python3 scripts/capture_evidence.py verify --status "$state"; exit "$s"' EXIT
  gofmt -l cmd internal > docs/evidence/after/verify/format.txt
  test ! -s docs/evidence/after/verify/format.txt
  python3 -m unittest discover -s scripts -p 'test_*.py' -v
  go build ./cmd/... ./internal/...
  go vet -tags=integration ./cmd/... ./internal/...
  go test -tags=integration -race -count=1 -json ./cmd/... ./internal/... | tee docs/evidence/after/verify/go-tests.jsonl
)
```

Признаки: пустой format.txt, exit 0 build/vet/tests, TestPostgres действительно
исполнены, не skip. Без test DSN integration target завершается ошибкой. Unit-only
`go test ./...` проверяет компоненты без БД; DB/atomicity свойства проверяются
integration-прогоном с PostgreSQL.
Общий integration run включает последовательный CHECK-NOTES и отдельный
TestPostgresConcurrentNoteNoninterference: 50/51 записей, notes/read/author-write,
оба порядка snapshot/lock. Второй дополнительный неизменённый run не нужен.

## Анализаторы

SAST, поиск секретов и SCA исходников не требуют запущенного приложения:

```sh
python3 scripts/security_scan.py --static
```

Для проверки конечного образа нужен запущенный app:

```sh
python3 scripts/capture_evidence.py stand --start
python3 scripts/smoke.py > docs/evidence/after/stand/health.txt
python3 scripts/demo.py > docs/evidence/after/stand/demo.json
python3 scripts/security_scan.py --image
```

Trivy проверяет точный image ID запущенного app; CycloneDX получается из того же
image report, а не filesystem scan. SBOM показывает состав, не заменяет CVE report.

DAST (единственная дополнительная Python-зависимость указана прямо в команде,
в CI — непосредственно в workflow):

```sh
python3 -m venv .local/dast-python
. .local/dast-python/bin/activate
python3 -m pip install PyYAML==6.0.3
python3 scripts/security_scan.py --dast
```

DAST выполняется только на собственном одноразовом internal-стенде без host-порта,
с синтетическими A/B/S1/S2 и тем же app image. Публичный проход и четыре auth
прохода сохраняют reports/coverage. Для каждой роли обязательны успешные чтения
и публичная запись, для специалиста — также внутренняя запись; 401-only или
GET/400-only не считаются полноценным auth coverage. Отдельно фиксируются ответы
на запросы активного сканера. Active scan ограничен минутой на actor и не
исчерпывает все rules/payloads. Logout и
переходы проверяет controlled API harness. Исходные request-bearing reports остаются
закрытыми в `.local/dast/`, наружу идут явно sanitized данные с original SHA-256.

Сканер начинает с явно заданных requestor-запросов: конкретного UUID и валидного JSON,
а не автоматически импортированных примеров API. Активные входы — JSON-тела;
заголовки, URL-path и query не входят в этот активный проход. Необязательный cursor
не генерируется из случайной строки; пагинацию проверяют отдельные Go-тесты.
HTTP sender обновляет только `public_revision` перед валидным JSON-запросом
сообщения/заметки, сохраняя атакующий текст и неизвестные поля. Это поддержка
состояния сканера, не изменение политики API: устаревшие версии проверяются
контролируемыми HTTP/DB-тестами, а не этим активным проходом.

Exit коды анализаторного сценария: **0** — полный запуск без находок, **2** —
находки для триажа, **1** — ошибка/незавершённая проверка. Ноль не доказывает
безопасность всего продукта. Gitleaks сканирует текущие файлы продукта без
сгенерированных отчётов и полную доступную историю путей продукта, включая отчёты.
Пути явно перечислены в `scripts/product_scope.py`; сканирование подкаталога,
shallow clone и история с нулём коммитов завершаются ошибкой, а не «чистым» отчётом.
Манифест сохраняет область, число коммитов, список проверенных файлов и журнал Gitleaks.
Точные доказанные
false positives сохраняются с исходным сигналом/обоснованием и повторным отчётом;
не разрешается молча игнорировать каталог истории или отключать детектор.

## CI и результаты

Один workflow `.github/workflows/ci.yml`: **verify, security, stand параллельно**,
затем **dast только после успеха всех трёх**. Stand передаёт один image artifact
в DAST. Отдельной evidence job нет; каждая job публикует собственные отчёты.
Go tests запускаются на runner с PostgreSQL service, не в тестовом образе.

GitHub Actions запускается непосредственно из корневого `.github/workflows/`;
перенос файлов или дополнительная публикация подкаталога не требуются.

`docs/evidence/before/` сохраняет необходимые исходные сигналы исправлений,
`docs/evidence/after/` — последний фактический прогон классов и `run-info.json`
с хешами исходников и артефактов, состоянием рабочего дерева, областью проверки,
версиями инструментов и image ID. Исходные и повторные результаты сохраняют
собственную идентичность. Навигация и интерпретация находятся в
[индексе](docs/evidence-index.md).

## Остановка и границы

```sh
docker compose --env-file .local/compose.env --profile test stop
```

Volumes и пароли сохраняются; down --volumes/reset автоматически не выполняется.
Перед будущим изменением схемы нужны backup/restore на синтетической копии.
Restart/commit не гарантируют сохранность при потере диска. Timeout после mutation
может следовать commit: перечитать состояние, не повторять запись автоматически.
Проверенная область — Docker на доверенном локальном хосте, синтетические данные
и loopback HTTP. Публичный порт, реальные данные или недоверенная сеть требуют
защиты транспорта и нового решения о выпуске.
