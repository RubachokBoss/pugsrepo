# Решение по Pugs Support ЕК3

**Решение: ОТКАЗ в выпуске.** Не условный выпуск, не внешний production и не
подтверждение сдачи/оценки. Область — доверенный локальный синтетический API.

[Индекс](evidence-index.md) · [Реестр](findings-register.md) · [Воспроизведение](../README.md)

## Критерий

Работающее ядро/SR-01–08/T-01–04; фактические build/tests/CI/SAST/secrets/SCA/
image/SBOM/DAST с достаточным auth coverage; разобранные значимые сигналы;
связь source/image/config/result и повторение ключевых команд. Критерий задан
до итога: неизвестный/невыполненный blocking gate означает отказ. Условный выпуск
не обходит gate и потребовал бы принятых человеком мер/владельцев/сроков для
неблокирующего остатка — они не предоставлены.

| Gate | Blocking | Состояние/основание |
|---|---|---|
| G-CORE | да | Выполнено локально: актуальные host Go unit/19 real-DB/race tests без skip, notes/experiment/rollback и реальный stop/start app+DB с сохранением session/card/history; это не clean submission commit |
| G-CHECKS | да | Четыре after-каталога содержат новые реальные результаты: SAST/secrets/source SCA/image/DAST чистые, соответствующий SBOM есть. Разные host/runtime платформы и ограничения описаны в индексе; CI отдельно не подтверждён |
| G-CI | да | Не подтверждено: general/ не опубликован как самостоятельный repo root, actual GitHub run/attempt/artifacts отсутствуют. Вложенный workflow в pugsrepo не активен |
| G-TRIAGE | да | Выполнено локально: исходные сигналы разобраны/исправлены, before сохранён без подмены версии, актуальный after retest чистый. Это не автоматическое принятие residual людьми |
| G-PROVENANCE | да | Не подтверждено: general/ untracked/dirty, локальный content hash не является submission commit. Нужна связь assessed/submission SHA, image и сохранённых CI artifacts |
| G-REPRO | да | Выполнено локально: README содержит команды/среду/признаки, native Go+PostgreSQL, source/security/image/DAST, same-image save/load/reuse и stop/start persistence фактически повторены. GitHub workflow пока только настроен |
| G-SCOPE | да | Только синтетика, loopback app, runtime DB без host-port, тестовый PG отдельно на loopback. Host/Docker/network assumptions и внешний untrusted probe остаются ограничениями, не доказана абсолютная изоляция |

## Остаточные риски и пересмотр

Нет TLS, перехваченный Bearer действует до expiry/revoke. In-process limiter
сбрасывается при рестарте, не distributed. Volume/commit — не backup после
потери диска. Bridge ingress допускает egress. Сравнение A/B/C и конкретный
триггер смены решения находятся в [реестре](findings-register.md).

Перед будущей сменой схемы нужны backup/restore синтетической копии; автоматический
down --volumes/reset не выполняется. Новый образ/версия/находка/ошибка требует
затронутого retest. Дополнительные анализы не закрывают отсутствующий базовый gate.

## Обязательства команды

Предоставить standalone URL, полный assessed/submission commit/tag ek3, реальный
завершённый CI и доступные primary artifacts. Подтвердить две цепочки вклада
каждого M1–M3, личное участие в анализах и человеческую проверку ИИ. Агент не
создаёт эти подтверждения и не меняет CONTRIBUTIONS.md/AI_USAGE.md.
URL+полный SHA/tag за 48 часов до защиты — ответственность команды; дата/факт
сдачи и своевременность не установлены. Пока хотя бы один blocking gate не закрыт,
решение остаётся отказом; зелёный локальный прогон сам его не отменяет.
