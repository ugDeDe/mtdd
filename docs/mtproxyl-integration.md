# Интеграция mtdd с MTProxyL — что поправить и добавить

Записка для разработчика MTProxyL. Описывает, что в mtdd уже готово и через
какие API это брать, и что осталось на стороне менеджера. Всё проверено по
коду ветки `dev` (коммит `d39f05c`).

Базовые факты API:
- Управляющий API: `http://control_host:control_port` (по умолчанию
  `127.0.0.1:9090`), токен из переменной `api_token_env` (по умолчанию
  `MTDD_API_TOKEN`), заголовок `Authorization: Bearer <token>`.
- Есть необязательный read-токен (`api_read_token_env`) — пускает только GET.
- Prometheus — отдельный порт `metrics_port` (по умолчанию 9091).
- Полный справочник — `docs/API.md` в репозитории mtdd.

---

## 1. Апстримы: WARP / AWG / донор (новое, коммит d39f05c)

Это то, что нужно включить в MTProxyL, чтобы снять блокировки для mtdd-цели.
Формат повторяет принятый в MTProxyL `[[upstreams]]`, поэтому настройки переносятся почти
один в один.

### Что добавилось в конфиг mtdd (`config.json`)

```json
"upstreams": [
  {"name": "donor", "type": "socks5", "address": "10.200.0.1:1080",
   "username": "u", "password": "p", "weight": 10},
  {"name": "local", "type": "direct", "scopes": "local"}
],
"masking_scope": "local",
"me_nat_ip": "198.51.100.20"
```

- `type`: `direct` (с этого хоста, опционально через `interface`
  = `SO_BINDTODEVICE`, или с `bind_address`) или `socks5` (через прокси).
- `address` для socks5: `IP:порт` или `[IPv6]:порт`, только числовой адрес.
- `username`/`password`: RFC 1929, задаются вместе, по 255 байт максимум.
- `interface`, `bind_address`: куда привязывать (для socks5 — соединение
  до прокси).
- `weight` 1..65535; `scopes` — массив или строка `"a,b"`; `enabled: false`
  пропускает запись. Нужна хотя бы одна запись без `scopes`.
- `masking_scope` — область апстримов для соединений маскировки (аналог
  `tls_fetch_scope`).
- `me_nat_ip` — адрес, с которого Telegram видит ME-соединения, когда он не
  равен адресу сокета (NAT, туннель с фиксированным выходом; аналог
  `middle_proxy_nat_ip`). Порт при этом должен сохраняться.

Куда что идёт: ME и Direct DC и загрузка `getProxyConfig`/`getProxySecret` —
через апстримы **общей** области; маскировка — через `masking_scope`.
Пароли в `GET /v1/config` не отдаются (только флаг `auth`).

### Что сделать в MTProxyL

1. Снять блокировки mtdd-цели: `mtdd_mgr_switch_blockers`, и
   `mtdd_unsupported` в `handle_upstream_command`, `handle_donor_command`,
   `handle_warp_command`, `handle_awg_command`.
2. В генераторе конфига mtdd (`generate_mtdd_config`) выводить `upstreams`,
   `masking_scope`, `me_nat_ip`.
3. Маппинг режимов MTProxyL:
   - **Донор по SOCKS5** → `{"type":"socks5","address":"<remote>:1080"}` в общей
     области + `{"type":"direct","scopes":"local"}` при локальном маск-бэкенде
     + `masking_scope: "local"`. Работает, включая ME.
   - **Свой AWG без SOCKS** → `{"type":"direct","interface":"mtpawg"}` +
     `me_nat_ip` = внешний адрес выхода туннеля.
   - **WARP (вариант C)** → только Direct-маршрут (`direct_fallback_dcs`),
     **без ad_tag**. ME через WARP невозможен (см. ниже).

### ВАЖНО про WARP + ME — не тратьте время

Проверено на живом сервере против настоящих ME. ME через Cloudflare WARP
**не поднимается** по двум независимым причинам:
1. WARP — симметричный NAT: внешний порт случайный на соединение из блока
   512 портов, предсказать нельзя (доля удачи несжимаемые ~1/512, не
   улучшается ни анклором, ни окном, ни занятием портов — проверено).
2. Внешний IP выхода у WARP свой на каждого адресата, ненаблюдаем и меняется
   между переподключениями туннеля, поэтому `me_nat_ip` в принципе не удержать
   верным.

Вывод: WARP годится только для Direct-маршрута (без рекламного тега). Для
«скрытый IP + ad_tag» нужен выход, сохраняющий порт: донор по SOCKS5 (порт
берётся из ответа SOCKS) или свой WG/AWG с NAT, сохраняющим порт, + `me_nat_ip`.

---

> Статус на стороне MTProxyL ниже выверен по коду их ветки `dev`
> (`lib/mtdd.sh`, `mtdd_mgr.sh`, `shaping.sh`, `stats.sh`, `mtproxyl.sh`).

## 2. Подозрительные адреса — в mtdd ГОТОВО, в MTProxyL НЕ подключено

В mtdd готово полностью. В MTProxyL dev — **не реализовано**: вызова
`/v1/suspects` нет нигде, таблицы/скоринга/nft-блокировки по списку нет.
Есть только проброс ключей `suspects`, `suspect_watch_score`,
`suspect_ban_score`, `suspect_ttl_hours` в `config.json` через `tune`
(`_MTDD_TUNE_WHITELIST`), обратно их никто не читает. Отдельной команды
`suspects` в `mtproxyl.sh` нет. Это настоящий пробел — ниже что отдаёт mtdd.

Конфиг:
- `suspects` (bool, по умолчанию off) — включает детектор.
- `suspect_watch_score` (0..100, дефолт 60) — адреса с таким score
  автоматически попадают в пер-стадийный журнал (`watch_ips`).
- `suspect_ban_score` (0..100, дефолт 0 = off) — при таком score соединения
  уходят в маскировку даже с валидным секретом (теневой бан в движке).
- `suspect_ttl_hours` (1..720, дефолт 168).

API: `GET /v1/suspects` (доступен read-токену). Параметры:
`sort=matches|score|hits|last_seen`, `limit`, `offset`, `min_matches`,
`min_score`, `format=json|ips`.
- `format=ips` отдаёт по одному адресу на строку — готово для набора nftables.
- JSON по каждой строке: `ip`, `matches`, `score`, `signals` (разбивка по
  сигналам), `hits`, `first_seen`, `last_seen`, `visits`, `user`, `sni`,
  `platform`, `tls`, `syn` (ttl/window/mss/wscale/layout), `watched`,
  `shadow_banned`, `real_client`. В корне — `total`, `filtered`, `by_matches`,
  `watched`, `shadow_banned`.

Сигналы: `canary`, `wrong_secret`, `port_check`, `repeat_visits`, `junk`,
`secret_text`, `raw_obfuscated2`.

Жёсткая блокировка (nftables) — внешняя, движок делает только теневой бан.
Готовый образец, как собрать nft-набор из API, — в `install.sh` команды
`suspects block [score]` / `suspects unblock` (тянет
`/v1/suspects?format=ips&min_score=N` и строит `table inet mtdd_suspects`).

Метрики: `mtdd_suspects{matches="N"}` и счётчики событий сигналов.

Что сделать в MTProxyL (пробел): добавить потребление `/v1/suspects` —
таблицу/вывод, и при желании nft-поток как в install.sh + дать настраивать
`suspect_ban_score`. Проброс `suspect_*` в конфиг у них уже есть, не хватает
только чтения и действия по списку.

---

## 3. Лимит устройств (по `auth_key_id`) — в mtdd ГОТОВО, в MTProxyL частично

В mtdd готово полностью. В MTProxyL dev — **только чтение списка**: они уже
дергают `GET /v1/users/{name}/devices` (`devices_ips()` → активные IP для
tc-шейпера, `cmd_active_ips`, `cmd_snapshot`), но **сам лимит `max_devices` не
ставят** — из лимитов пользователя у них только `max_unique_ips`
(`mtdd_user_setlimits` → `_mtdd_limit_field max_unique_ips`). Команды
`devices` в `mtproxyl.sh` нет.

Что сделать в MTProxyL (пробел): прокинуть запись `max_devices` — плcaбинг уже
есть (`_mtdd_patch` → `PATCH /v1/users/{name}`, тем же путём идут rate-лимиты),
нужно лишь добавить поле `max_devices` в тело патча и в редактор пользователя.
Опционально — экран устройств из того же `/devices` (они его уже читают ради
IP). Ниже — что именно отдаёт mtdd.

Доделывать в mtdd нечего.

- Поле пользователя `max_devices` (1..1000000, `null` = без лимита).
  Устройство = уникальный `auth_key_id` на DC. Новый ключ сверх лимита
  вытесняет самый давний простаивающий; соединение с новым ключом закрывается
  с причиной `device_limit`.
- Конфиг: `device_window_seconds` (60..86400, дефолт 900) — сколько ключ висит
  в счётчике после закрытия.

API:
- Задать: `POST /v1/users` или `PATCH /v1/users/{name}` с полем
  `max_devices` (число, `null` снимает).
- Список устройств: `GET /v1/users/{name}/devices` (read-токен). Отдаёт
  `devices_connected`, `devices` (включая недавно отключившихся) и `keys[]`
  с полями `id` (8-символьная метка), `dc`, `connections`, `connected`,
  `idle_seconds`, `ip`, `platform`.

Метрики: `mtdd_user_devices_connected{user}`, `mtdd_user_devices{user}`,
`mtdd_relay_closes_total{reason="device_limit"}`.

Что сделать в MTProxyL: поле `max_devices` в редакторе пользователя и экран
устройств из `/v1/users/{name}/devices`.

---

## 4. Шейпер (ограничение скорости) — в MTProxyL УЖЕ СДЕЛАНО целиком

Доделывать не нужно — проверено, в MTProxyL dev работают все три механизма:

- **Персональный лимит пользователя** — через API mtdd.
  `mtdd_user_setrate` → `_mtdd_patch` → `PATCH /v1/users/{name}` с
  `rate_limit_up_bytes_per_sec`/`rate_limit_down_bytes_per_sec` (команда
  `secret setrate`, бит/с → байт/с, минимум 1024). Применяется сразу, в т.ч. к
  открытым сессиям.
- **Медиа-лимиты** — через `config.json` + SIGHUP, и это правильный путь.
  `mtdd_media_set` → `mtdd_config_set media_user_rate_kbps/media_total_rate_kbps`
  → `mtdd_reload` (`systemctl reload`, то есть SIGHUP; на старом main без
  полного API — рестарт). Команда `media`, guard `engine_is_mtdd`.
- **Пер-IP tc-шейпинг** (`shaping.sh`) — для mtdd тоже, список IP берётся из
  `/v1/users/{name}/devices` (active-ips); конфиг mtdd при этом не трогается.

То есть на стороне mtdd медиа-лимиты живут только в `config.json` и
перечитываются по SIGHUP (`Runtime::set_media_limits`/`set_tunables`,
HTTP-эндпоинта нет) — и MTProxyL уже корректно это использует. Отдельный
API-маршрут под медиа mtdd **не требуется**.

Опционально (если захотят file-less API-контроль медиа без правки конфига) —
это доработка в mtdd по образцу `/v1/ad-tag`: хук в `ControlServer::Options`
(как `ad_tag_hook`) → маршрут в `http_routes.cpp` → `handle_*` в
`http_server.cpp` → привязка к `runtime.set_media_limits`/`set_tunables` в
`main.cpp` → тест как `HttpAdTagTest`. Но это по желанию, не пробел.

Метрики шейпера: `mtdd_*` по rate/backpressure в `/metrics` и `docs/TECHNICAL.md`.

---

## 4c. ad_tag теперь опционален в mtdd — ИСПРАВЛЕНО

Было: утверждение README MTProxyL «`--ad-tag` обязателен (mtdd без него не
ставится)» действительно отражало старое поведение mtdd — тег жёстко
требовался в `config.cpp`, `runtime.cpp` и `middle_end.cpp`, а
`RPC_PROXY_REQ` всегда нёс блок `TL_PROXY_TAG`. Это было ограничение mtdd, а
не протокола (официальный MTProxy работает без тега).

**Исправлено.** ad_tag стал необязательным:
- `config.json`: `ad_tag` можно опустить — тогда прокси работает без
  спонсорского канала. Если задан, по-прежнему 32 hex и не из одних нулей.
- `RPC_PROXY_REQ` без тега снимает флаг `kFlagHasAdTag` и **полностью
  опускает** блок `TL_PROXY_TAG` вместе с полем `extra_size` (кадр
  `56 + payload`, а не `84 + payload`). Формат сверен с эталонным MTProxy (при
  отсутствии тега поле `extra_size` не пишется вовсе).
- `install.sh`: `--ad-tag` необязателен; в диалоге установки Enter пропускает
  тег, в сгенерированный конфиг `ad_tag` тогда не попадает.
- `set_ad_tag`/`/v1/ad-tag`: нулевой тег теперь очищает тег (переводит в
  режим «без тега»); `POST /v1/ad-tag` по-прежнему принимает только валидный
  32-hex тег, сброс — через `DELETE`.

Покрыто тестами (`MiddleEnd.NoAdTagOmitsTheProxyTagBlock` — побайтовый кадр
без тега; `UserAdTag.NoGlobalTagRelaysWithoutTheProxyTag` — сквозной релей
через фейковый ME; конфиг/инсталлер-тесты). **Оговорка:** кадр без тега против
**живого** ME в проекте не прогонялся (нет тестового ME-стенда), только против
эталонного кадра и фейкового ME; перед продакшеном желателен один
live-ME smoke-тест.

Для MTProxyL: условие «mtdd без ad-tag не ставится» в README можно снять —
в актуальном mtdd тег необязателен и при его отсутствии прокси работает без
спонсорского канала.

## 4d. Статистика по IP: «seen» против «active» и HLL — важная особенность mtdd

У mtdd **две** меры уникальных IP, и путать их с онлайн-счётчиками других прокси нельзя:

- **seen** — IP учтён в момент аутентифицированного рукопожатия. Это прямой
  аналог обычного `ip_active` (онлайн-уникальные, кто подключился).
- **active** — IP, чьи соединения передали не меньше `unique_ip_min_bytes`
  (по умолчанию **1 MiB**, c2s+s2c). Это строже: признак реальной сессии
  (клиент действительно пользовался прокси, а не просто прошёл рукопожатие и
  отвалился; при заданном `ad_tag` — и получил спонсорский канал). Таких
  **кратно меньше**, чем `seen`.

`unique_ip_min_bytes` настраивается; `0` означает «active == seen» (годится при
рукопожатии).

Где это в API/метриках:
- **Онлайн сейчас** — `GET /v1/status`: `online.seen` и `online.active`.
  Метрики: `mtdd_unique_ips_seen`, `mtdd_unique_ips_active`,
  `mtdd_unique_ips_min_bytes`. В `/v1/stats` (system) — `unique_ips_seen` и
  `unique_ips_active`. На пользователя — `unique_ips_seen`/`unique_ips_active`.
- **История (HLL)** — глобально, по календарным периодам hour/day/week (UTC;
  неделя с понедельника), **два набора** скетчей (seen и active), 1024
  регистра, относительная ошибка ~3.25%. В `/v1/status`:
  `hour|day|week` → `{seen, active}`. В `/v1/stats`: `unique_ip_history` с
  `estimate`/`started_at` по периодам, `*_active`, и `collection_started_at`.
  Метрики: `mtdd_unique_ips_estimate{period}`,
  `mtdd_unique_ips_active_estimate{period}`,
  `mtdd_unique_ips_period_start_seconds{period}`. Хранится в
  `unique_ip_stats_path` (только регистры и ключ, **без самих IP**).

Какую меру когда использовать:
- **Сравнение с дашбордами других прокси / мониторинг нагрузки** — берите `seen`
  (онлайн) и `mtdd_unique_ips_estimate` (история). Это сопоставимо с
  обычным `ip_active`.
- **Учёт реальных пользователей / рекламных показов** — берите `active`
  (`mtdd_unique_ips_active`, `mtdd_unique_ips_active_estimate`). Именно эта
  цифра отражает, сколько людей действительно воспользовались прокси (и
  увидели спонсорский канал), а не просто коснулись порта.

**Рекомендация для панели MTProxyL:** сделать **отдельную страницу
HyperLogLog-статистики** — уникальные `seen` и `active` за hour/day/week с
`started_at` и `collection_started_at`, отдельно от обычных онлайн-
счётчиков. Иначе операторы спутают строгий mtdd `active` (≥1 MiB) с обычным
`ip_active` (просто онлайн) и недосчитаются на порядок. На этой же странице
стоит показывать `unique_ips_min_bytes`, чтобы был виден порог «active».

## 5. Версии и каналы (коммит d1a5efa) — изменилось, учесть в менеджере

CI теперь публикует так:
- `main` → новый неизменяемый релиз `vX.Y.Z` с пометкой Latest на каждую
  сборку (PATCH растёт сам, MINOR/MAJOR — правкой файла `VERSION`).
  Последний всегда по
  `https://github.com/ugDeDe/mtdd/releases/latest/download/mtdd-linux-x86_64`.
- `dev` → единственный пререлиз `channel-dev`, перезаливается каждой сборкой.
- `channel-main` больше **не** обновляется.

Если MTProxyL берёт бинарник через `api.github.com/.../releases/tags/channel-main`
— переключиться: для `main` на `releases/latest`, для `dev` оставить
`channel-dev`. Версия теперь в `mtdd --version` и в метрике `mtdd_build_info`
(формат `X.Y.Z` для релиза или `dev-<sha>`), можно показывать конкретную сборку.

---

## 6. ServerHello без нарезки средствами mtdd

Для цели `mtdd` профиль без принудительной нарезки ServerHello уже доступен
без Zapret: `server_hello_chop_bytes` по умолчанию равен `0`. Это соответствует
`sh=0` в части нарезки. TCP по-прежнему может делить ответ на сегменты.

- При генерации нового конфига оставьте ключ
  [`server_hello_chop_bytes`](CONFIG.md) отсутствующим или запишите `0`.
- При обновлении сохраняйте явно заданное значение. Если менеджер сам
  записывал `92` как прежний дефолт и может отличить его от выбора оператора,
  замените это значение на `0`. Если происхождение значения неизвестно,
  сохраните его.
- Перед применением проверьте сгенерированный конфиг командой
  `mtdd --config /путь/к/config.json --check-config`. После применения
  проверьте эффективное значение через `GET /v1/config`.

Результаты A/B из отчёта MTProxyL получены при активном PAWS и не показывают,
каким будет эффект на mtdd без Zapret. `TCP_INFO` в журнале `watch_ips`
показывает счётчики TCP-сокета; по ним нельзя подтвердить `fake_acked`.
В mtdd нет аналога этой автоэскалации на уровне сокета.

---

## Сводка приоритетов для MTProxyL

Реальные пробелы (отсортировано):
1. **Апстримы** — снять блокировки mtdd (`mtdd_mgr_switch_blockers` и гварды
   WARP/донор/AWG/upstream) и выводить `upstreams`/`masking_scope`/`me_nat_ip`
   в `generate_mtdd_config`. Разблокирует донор/AWG; WARP — только Direct, без
   тега (ME через WARP невозможен).
2. **Подозрительные** — не реализовано: добавить потребление `/v1/suspects`
   (таблица + при желании nft-блок). Проброс `suspect_*` в конфиг уже есть.
3. **Лимит устройств** — добавить запись `max_devices` (`/devices` они уже
   читают, лимит не ставят; плcaбинг `_mtdd_patch` готов).
4. **Релизы** — переключить загрузку бинарника `main` на `releases/latest`
   (`channel-main` больше не обновляется); `dev` оставить на `channel-dev`.

Что уже сделано в MTProxyL и трогать не надо:
- **Шейпер** целиком: персональный rate через API, медиа через
  `config.json`+SIGHUP, пер-IP tc через `/v1/users/{name}/devices`.
- Чтение списка устройств (для активных IP и tc-шейпера).
- Проброс `suspect_*`/`device_window_seconds` в конфиг через `tune`.

Опционально в mtdd (не пробелы): API-маршрут под медиа/тюнинг по образцу
`/v1/ad-tag` — только если захотят рулить медиа без правки файла.

Особенности, которые стоит учесть в панели/требованиях:
- **ad_tag теперь опционален** (раздел 4c, исправлено) — можно снять из
  README условие «mtdd без ad-tag не ставится».
- **`seen` vs `active` по IP** (раздел 4d) — `seen` ≈ обычный `ip_active`,
  а mtdd `active` (≥1 MiB) строже и кратно меньше; для HLL-истории стоит
  сделать отдельную страницу, чтобы не путать с онлайн-счётчиками.
