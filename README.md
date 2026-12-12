# Pugs Support — промежуточный снимок 2/3

M1 + M2: идентификация, ACL, чтение карточек и двух отдельных историй.

Это проекция готового general/, не фактическая история авторства.
Общая схема БД, DTO, строгий JSON, лимиты и среда запуска — зависимости init;
их наличие не приписывает весь совместный результат Роману.

## Доступный API

- `GET/HEAD /healthz`, `POST /api/v1/sessions`, `DELETE /api/v1/sessions/current`.
- `GET /api/v1/tickets`, `GET /api/v1/tickets/{id}`,
  `GET /api/v1/tickets/{id}/messages`, `GET /api/v1/tickets/{id}/notes`.

Создание обращений, добавление сообщений/заметок и переходы добавит M3.
Недоступные пути дают 404, POST на имеющиеся read-only пути — 405.
На этапе чтения доступны только уже имеющиеся синтетические строки БД.

## Локальная проверка и запуск

Нужны Go из go.mod, Docker Compose и Python 3.13. Команды — из этого каталога:

```sh
GOSUMDB=sum.golang.org go build ./...
GOSUMDB=sum.golang.org go test ./...
python3 scripts/prepare_stand.py --provision
python3 scripts/smoke.py
```

Только собственный loopback-стенд и синтетические данные. Секреты создаются
в закрытом .local/, который не входит в поставку. Полный demo/DAST,
предметные DB/race-тесты и CI требуют третьего импорта. DAST-файлы M2 —
подготовка финальной проверки, а не работающий read-only DAST-контур.
Сохранённые отчёты полного general/ будут добавлены только на третьем этапе:
их source hashes не соответствуют промежуточным проекциям.

[Паспорт](PROJECT.md) · [Контракт](api/openapi.yaml) · [Вклад](CONTRIBUTIONS.md) · [Помощь ИИ](AI_USAGE.md)
