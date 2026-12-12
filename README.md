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

Все команды — из `general/`, после отдельной публикации — из корня учебного repo.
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
  go build ./...
  go vet -tags=integration ./...
  go test -tags=integration -race -count=1 -json ./... | tee docs/evidence/after/verify/go-tests.jsonl
)
```

Признаки: пустой format.txt, exit 0 build/vet/tests, TestPostgres действительно
исполнены, не skip. Без test DSN integration target завершается ошибкой. Unit-only
`go test ./...` не требует БД, но не подтверждает DB/atomicity свойства.
Общий integration run включает последовательный CHECK-NOTES и отдельный
TestPostgresConcurrentNoteNoninterference: 50/51 записей, notes/read/author-write,
оба порядка snapshot/lock. Второй дополнительный неизменённый run не нужен.

## Анализаторы

SAST, секреты и source SCA не требуют запущенного приложения:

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
прохода сохраняют reports/coverage; 401-only не считается auth coverage. Active
scan ограничен минутой на actor и не исчерпывает все rules/payloads. Logout и
переходы проверяет controlled API harness. Исходные request-bearing reports остаются
закрытыми в `.local/dast/`, наружу идут явно sanitized данные с original SHA-256.

Exit коды анализаторного сценария: **0** — полный запуск без находок, **2** —
находки для триажа, **1** — ошибка/незавершённая проверка. Ноль не доказывает
безопасность всего продукта. Gitleaks сканирует source tree без generated reports
и полную доступную product history; shallow clone — ошибка. Точные доказанные
false positives сохраняются с исходным сигналом/обоснованием и повторным отчётом;
не разрешается молча игнорировать каталог истории или отключать детектор.

## CI и результаты

CONTRIBUTIONS.md и AI_USAGE.md сохраняют исторические записи ЕК1, включая упоминания
удалённого теперь check_docs.py. Это старые следы работы, не описание текущего
конвейера. В рамках упрощения эти журналы не редактировались; параллельная
актуализация записей не выдаётся за подтверждение личной проверки участников.

Один workflow `.github/workflows/ci.yml`: **verify, security, stand параллельно**,
затем **dast только после успеха всех трёх**. Stand передаёт один image artifact
в DAST. Отдельной evidence job нет; каждая job публикует собственные отчёты.
Go tests запускаются на runner с PostgreSQL service, не в тестовом образе.

Workflow пока вложен в `general/` текущего pugsrepo и здесь GitHub не активирует
его. Команда отдельно публикует general/ как repo root; actual CI URL/commit/run
нельзя заменить локальными результатами. Git/commit/push/tag агент не выполняет.

`docs/evidence/before/` сохраняет необходимые исходные сигналы исправлений,
`docs/evidence/after/` — последний фактический прогон классов и `run-info.json`
с source hashes, commit/dirty state, scope, инструментами и image ID. Пока general/
untracked/dirty, это local snapshot, не проверенный чистый HEAD. Новые результаты
не получают дату/идентичность старых, а before не переписывается. Все объяснения
и ссылки находятся в [индексе](docs/evidence-index.md), не в README каталога reports.

## Остановка и границы

```sh
docker compose --env-file .local/compose.env --profile test stop
```

Volumes и пароли сохраняются; down --volumes/reset автоматически не выполняется.
Перед будущим изменением схемы нужны backup/restore на синтетической копии.
Restart/commit не гарантируют сохранность при потере диска. Timeout после mutation
может следовать commit: перечитать состояние, не повторять запись автоматически.
Loopback binding не доказывает все свойства host/Docker/L2 network; внешний
untrusted probe не выполнен, TLS отсутствует. Публичный порт/реальные данные/
недоверенный клиент меняют область и требуют нового решения о выпуске.
