> Проекция поставки 2/3, не история создания и не новая личная проверка.
> Общие описания, ссылки на будущие файлы, журнал помощи ИИ и сохранённые
> сведения о проверках относятся к исходному полному general/, не к этому
> неполному снимку. Доступный API и ограничения перечислены в README.md.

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


Исходные и повторные отчёты относятся к полному general/ и войдут на этапе M3.

## Достаточность CHECK-NOTES — область M2

Одного отсутствия текста заметки недостаточно: нужно сравнить публичные
counts/cursors/revision/order, проверить границы страниц и оба порядка
конкурентных операций. Эксперимент и его отчёт добавит M3 вместе с записью.
