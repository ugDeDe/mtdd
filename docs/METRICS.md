# Метрики Prometheus

Справочник всех метрик, которые mtdd отдаёт на `/metrics`. Источник истины —
`Statistics::prometheus_text()` в `src/control/statistics.cpp`; при
добавлении метрики обновляйте этот файл.

## Содержание

- [Как забирать](#как-забирать)
- [Общие правила](#общие-правила)
- [Процесс и подключения](#процесс-и-подключения)
- [Рукопожатия и FakeTLS](#рукопожатия-и-faketls)
- [Уникальные IP](#уникальные-ip)
- [Пользователи](#пользователи)
- [Буферы и память](#буферы-и-память)
- [Закрытия relay](#закрытия-relay)
- [Подозрительные адреса и JA4](#подозрительные-адреса-и-ja4)
- [WEB-прокси](#web-прокси)
- [Шейпинг медиа](#шейпинг-медиа)
- [Middle-End по DC](#middle-end-по-dc)
- [Прямое подключение к DC](#прямое-подключение-к-dc)
- [Реакторы (workers)](#реакторы-workers)
- [API управления](#api-управления)

## Как забирать

Рекомендуемый путь — отдельный слушатель `metrics_host:metrics_port`
(по умолчанию `127.0.0.1:9091`) с metrics-токеном (`metrics_token_env`). На
этом порту доступен только `GET /metrics`. На порту API `/metrics` отдаётся
только admin-токену; этот путь устарел. Подробности о токенах — в
[API.md](API.md#подключение-и-токены).

```yaml
scrape_configs:
  - job_name: mtdd
    authorization:
      credentials_file: /etc/prometheus/mtdd-metrics.token
    static_configs:
      - targets: ["127.0.0.1:9091"]
```

## Общие правила

- Все имена начинаются с `mtdd_`. `# HELP`/`# TYPE` выводятся только у части
  метрик; тип ниже указан по смыслу: `counter` (суффикс `_total`, только
  растёт с запуска процесса) или `gauge` (текущее значение).
- Метки ограничены по числу значений: адресов клиентов, секретов,
  идентификаторов соединений и отпечатков JA4 в метках нет. Исключение —
  метка `user` (имя пользователя) и `domain` (домен маскировки).
- Метка `dc` — номер DC Telegram со знаком: `-203`, `-5`…`-1`, `1`…`5`,
  `203`, всё остальное — `other`. Отрицательные — медиа-DC.
- Метка `worker` — номер реактора с нуля.
- `direction`: `c2s` — от клиента к Telegram, `s2c` — обратно.
- Часть серий появляется только после первого события (отмечено «если
  не 0»): отсутствие серии означает ноль.
- Значения по DC (`mtdd_me_*`, `mtdd_direct_*`) суммируются по всем
  реакторам; разбивка по реакторам — в `mtdd_worker_*`.

## Процесс и подключения

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_build_info{version}` | gauge | Всегда `1`; версия сборки в метке |
| `mtdd_uptime_seconds` | gauge | Время работы процесса |
| `mtdd_connections_active` | gauge | Открытые клиентские подключения (включая логические WEB-потоки) |
| `mtdd_client_slot_extra_fds` | gauge | Дополнительные FD, которыми сейчас владеют клиентские слоты всех реакторов |
| `mtdd_connections_accepted_total` | counter | Принятые TCP-подключения |
| `mtdd_connections_rejected_total{reason}` | counter | Отказы по причинам (см. ниже) |
| `mtdd_handshakes_pending` | gauge | Подключения, занимающие слот рукопожатия (`max_handshakes`) |
| `mtdd_backpressure_events_total{direction}` | counter | Остановки чтения из-за переполненной очереди или бюджета буферов (отказ `client_read` учитывается и здесь как `c2s`); если не 0 |

В `mtdd_client_slot_extra_fds` входят сокеты backend fallback и Direct,
в том числе во время установления соединения, пока слот владеет FD.
Клиентская сторона, общие ME-сокеты, слушатели и служебные FD в gauge
не входят. Реакторы читаются последовательно, при одновременных изменениях
сумма относится к интервалу чтения.

Значения `reason` у `mtdd_connections_rejected_total`: `overload`
(`max_connections`), `rate_limited`, `auth_failed`, `handshake_timeout`,
`invalid_request`, `user_connection_limit`, `user_expired`,
`user_quota_exceeded`, `user_ip_limit`, `buffer_budget` (глобальный бюджет
буферов), `handshake_budget_stall`, `me_unavailable`, `other`.

Долю обрывов на рукопожатии удобно считать как
`rate(mtdd_connections_rejected_total{reason="handshake_timeout"}[5m]) /
rate(mtdd_connections_accepted_total[5m])`.

## Рукопожатия и FakeTLS

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_handshakes_total{result}` | counter | Завершённые рукопожатия: `success`, `failure`, `timeout`, `replay` |
| `mtdd_web_tls_handshakes_total{result}` | counter | TLS-рукопожатия собственного WEB-входа (не FakeTLS, в `mtdd_handshakes_total` не входят): `done` (сокет передан шлюзу под kTLS), `tls_failed` (ошибка TLS или записи полёта), `ktls_failed` (ядро не приняло ключи) |
| `mtdd_own_tls_handshakes_total{result}` | counter | TLS-рукопожатия своего сайта `tls_domain` (`own_tls`, не FakeTLS, в `mtdd_handshakes_total` не входят): `done` (сессия под kTLS релеится на `own_tls.site`), `tls_failed`, `ktls_failed` — как у WEB-входа |
| `mtdd_handshake_clock_skew_total{client_clock,skew}` | counter | ClientHello с отклонением часов клиента: `client_clock` — `behind`/`ahead`, `skew` — `le_300s`, `le_600s`, `le_1200s`, `gt_1200s`. Окно — `client_clock_skew_seconds` ([CONFIG.md](CONFIG.md)) |
| `mtdd_handshake_throttled_total` | counter | ClientHello с адреса, превысившего порог неудачных проверок: ключи проверялись только по подсказкам |
| `mtdd_handshake_throttled_scans_total` | counter | ClientHello с такого адреса, которым всё же проверены все ключи (раз в `hello_throttle_scan_interval_ms`) |
| `mtdd_handshake_revoked_total{reason}` | counter | ClientHello и заголовки dd с отозванным секретом: `deleted` (пользователь удалён), `rotated` (секрет сменён), `disabled` (пользователь отключён). Маскируются как неудачные, но не считаются подбором. По секретам — `GET /v1/stats/revoked` |
| `mtdd_handshake_hmac_attempts_total` | counter | Вычисления HMAC при проверке ClientHello (по одному на ключ-кандидат) |
| `mtdd_replay_cache_entries` | gauge | Записей в кеше повторов ClientHello |
| `mtdd_replay_cache_evicted_total` | counter | Живые записи, вытесненные из кеша повторов из-за нехватки места |
| `mtdd_server_hello_auto_delay_total{delay}` | counter | ServerHello, задержанные автоматически (`server_hello_delay_auto`), по корзинам `le_1ms`, `le_5ms`, `le_10ms`, `le_25ms`, `le_50ms`, `le_100ms` |
| `mtdd_server_hello_auto_delay_us_total` | counter | Сумма автоматических задержек, мкс |
| `mtdd_hello_paced_total{result}` | counter | Рукопожатия FakeTLS и TLS-входа WEB сверх темпа `hello_pace_*`: `delayed` — ServerHello ждал очереди, `dropped` — очереди не было в пределах `hello_pace_wait_max_ms`, соединение закрыто без ответа. `dropped` не считается ни отказом (`mtdd_connections_rejected_total`), ни неудачным рукопожатием |
| `mtdd_masking_server_processing_us{domain,quantile}` | gauge | Время обработки ClientHello настоящим сервером домена маскировки: `quantile` `0.25`, `0.5`, `0.75`, мкс; выводится, когда есть замеры |
| `mtdd_masking_server_processing_samples{domain}` | gauge | Число замеров для квантилей выше (до 8) |
| `mtdd_masking_server_flight_records{domain}` | gauge | Из скольких записей состоит зашифрованный полёт настоящего сервера домена. FakeTLS отвечает одной; больше 1 — расхождение заметно активной проверке, в журнал пишется предупреждение ([TECHNICAL.md](TECHNICAL.md#наблюдаемость)) |

## Уникальные IP

IPv6 считаются по `/64`. «Видели» (`seen`) — адрес прошёл рукопожатие;
«активны» (`active`) — соединения адреса передали не меньше
`unique_ip_min_bytes` полезной нагрузки. Подробнее —
[API.md](API.md#статистика).

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_unique_ips_seen` | gauge | Уникальные адреса онлайн, учтённые при рукопожатии |
| `mtdd_unique_ips_active` | gauge | Уникальные адреса онлайн, прошедшие порог трафика |
| `mtdd_unique_ips_min_bytes` | gauge | Текущий порог `unique_ip_min_bytes` |
| `mtdd_unique_ips_estimate{period}` | gauge | Оценка HyperLogLog (погрешность ≈3 %) уникальных адресов за текущий календарный `hour`/`day`/`week`. Адреса, которые уже на связи, засчитываются в новый период за первые секунды (до 10) |
| `mtdd_unique_ips_active_estimate{period}` | gauge | То же только для адресов, прошедших порог трафика |
| `mtdd_unique_ips_period_start_seconds{period}` | gauge | Начало текущего периода, Unix-время |
| `mtdd_unique_ips_collection_started_seconds` | gauge | Когда начат сбор истории, Unix-время |
| `mtdd_unique_ips_checkpoint_failures_total` | counter | Неудачные записи истории в `unique_ip_stats_path` |
| `mtdd_unique_ips_observation_failures_total` | counter | Наблюдения адресов, которые не удалось учесть |
| `mtdd_quota_checkpoint_failures_total` | counter | Ошибки сохранения расхода квот. В памяти расход сохраняется, после перезапуска возможна потеря изменений с последней удачной записи |
| `mtdd_metadata_refresh_failures_total` | counter | Неудачные обновления обязательных метаданных ME. Последняя рабочая версия сохраняется, отмена при остановке не учитывается |
| `mtdd_metadata_ipv6_failures_total` | counter | Ошибки загрузки или разбора необязательного списка IPv6. Продолжают работать IPv4 и ранее загруженный список IPv6 |

## Пользователи

Метка `user` — имя пользователя. Серии есть у каждого пользователя из
`users.json`.

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_user_connections_active{user}` | gauge | Активные подключения пользователя |
| `mtdd_user_unique_ips_seen{user}` | gauge | Уникальные адреса пользователя онлайн (после рукопожатия) |
| `mtdd_user_unique_ips_active{user}` | gauge | Из них прошедшие порог трафика |
| `mtdd_user_devices_connected{user}` | gauge | Подключённые устройства (по `auth_key_id`) |
| `mtdd_user_devices{user}` | gauge | Подключённые плюс недавно отключившиеся в окне `device_window_seconds` |
| `mtdd_user_quota_used_bytes{user}` | gauge | Полезная нагрузка (c2s+s2c), засчитанная в квоту с последнего сброса |
| `mtdd_user_payload_bytes_received_total{user,direction}` | counter | Полезная нагрузка пользователя по направлениям |
| `mtdd_user_rate_*{user,…}` | gauge | Лимит скорости пользователя; см. [шейпинг](#шейпинг-медиа) |

## Буферы и память

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_buffer_bytes{state}` | gauge | Байты в буферах соединений: `queued` (в очереди), `pending_write` (ждут записи в сокет), `relay` (в пути relay) |
| `mtdd_buffer_budget_bytes` | gauge | Занятая часть глобального бюджета буферов (`global_buffer_bytes`) |
| `mtdd_buffer_budget_refusals_total{kind}` | counter | Отказы бюджета буферов: `client_read` (чтение клиента приостановлено), `accept` (слушатель перестал принимать подключения), `me_dial` (ME-соединение не открыто), `web_session` (новая WEB-сессия или WebRTC-канал не принят: доля reactor, вместе с очередями WEB, исчерпана) |
| `mtdd_me_pending_buffer_bytes` | gauge | Байты, ждущие отправки в ME |
| `mtdd_client_pool_objects` | gauge | Объекты клиентов в пуле повторного использования |
| `mtdd_client_allocations_total` | counter | Новые выделения объектов клиентов |
| `mtdd_client_reuses_total` | counter | Объекты клиентов, взятые из пула |

## Закрытия relay

`mtdd_relay_closes_total{reason}` (counter) — закрытые relay-сессии по
причинам. Все значения выводятся всегда:

| `reason` | Когда |
| --- | --- |
| `client_eof` | Клиент закрыл соединение и сессия выгружена. Сюда же попадают WEB-потоки, закрытые мостом или вместе с сессией |
| `client_error` | Ошибка сокета клиента (reset, broken pipe) |
| `client_timeout` | TCP keepalive или `TCP_USER_TIMEOUT` обнаружил мёртвого клиента (`ETIMEDOUT`) |
| `idle_timeout` | Нет трафика дольше `idle_timeout_seconds` |
| `me_lost` | ME-соединение клиента упало или выведено из пула |
| `backpressure` | Исчерпан бюджет буферов или лимит очереди |
| `remote_close` | Middle-End прислал `RPC_CLOSE_CONN`; в Direct — DC закрыл соединение (FIN), и очередь клиента выгружена или истёк `shutdown_timeout_seconds` |
| `revoked` | Пользователь отключён, удалён или его секрет сменён |
| `shutdown` | Остановка процесса |
| `device_limit` | Превышен `max_devices` пользователя |
| `max_age` | Простаивающая сессия пережила свой срок `relay_max_age_*` |
| `other` | Прочее |

## Подозрительные адреса и JA4

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_suspect_events_total{signal}` | counter | Сработавшие признаки: `probe_session` (A), `secret_text` (B), `raw_obfuscated2` (C), `multi_mode` (D), `wrong_secret` (E), `port_check` (F), `repeat_visits` (G), `junk` (H), `canary` (K) |
| `mtdd_suspects{matches}` | gauge | Адреса в таблице подозреваемых по числу разных признаков (`1`…`9`) |
| `mtdd_suspect_shadow_bans_total` | counter | Адреса, отправленные в теневой бан |
| `mtdd_ja4_fingerprints` | gauge | Отпечатков JA4 в таблице (до 256) |
| `mtdd_ja4_evictions_total` | counter | Отпечатки, вытесненные при заполнении таблицы |
| `mtdd_ja4_unsampled_total` | counter | Неудачные ClientHello сверх лимита 200/с, учтённые без отпечатка |

Признаки и веса описаны в README («Подозрительные адреса и fraud score»),
таблица — в [API.md](API.md#подозрительные-адреса) и
[API.md](API.md#отпечатки-ja4).

## WEB-прокси

Выводятся, только когда WEB включён. Логические WEB-потоки дополнительно
учитываются в общих метриках подключений и пользователей.

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_web_bridge_pages_total` | counter | Выданные страницы моста (подлинный запрос) |
| `mtdd_web_sessions_created_total` | counter | Созданные сессии |
| `mtdd_web_queue_bytes` | gauge | Сумма данных в прикладных очередях WEB и RTC по всем реакторам. Сравнивается с `web.queue_high_water_bytes`; не включает буферы ядра и SCTP |
| `mtdd_web_sessions{carrier}` | gauge | Живые сессии: `websocket`, `https` или `webrtc` |
| `mtdd_web_streams` | gauge | Живые логические потоки |
| `mtdd_web_streams_refused_total` | counter | `OPEN`, отклонённые ядром или лимитом |
| `mtdd_web_ws_resumes_total` | counter | Сессии v2, продолженные на новом WebSocket после обрыва |
| `mtdd_web_rtc_bridges_total{api,embed}` | counter | Сессии, мост которых сообщил о WebRTC: `api` — есть ли в документе `RTCPeerConnection` (`available`/`absent`); `embed` — `app` (WebView клиента) или `loopback` (iframe в loopback-странице Desktop в системном браузере). Метки не идентифицируют платформу. Один раз на сессию; мост сообщает только при включённом WebRTC |
| `mtdd_web_rtc_bridge_sessions{api,embed}` | gauge | Живые сессии по тем же видам моста: потолок доли WebRTC в снимке |
| `mtdd_web_rtc_channel_sessions{api,embed}` | gauge | Из них сейчас на канале WebRTC |
| `mtdd_web_rtc_bridge_ends_total{bridge,server}` | counter | Каналы, которые покинул мост, по его причине и по причине сервера. Мост сообщает причину на новом WebSocket (`tproxy-rtc-end.<причина>.<секунды>`) или в новом заходе HTTPS (`X-Rtc-End`). `silent` — сервер молчал `2 × poll + 10` с, `stall` — нет подтверждения uplink в пределах детектора `web.stall_seconds`, `dc_close`/`dc_error` — браузер закрыл канал или сообщил об ошибке, `ice_failed` — отказ ICE, `pc_closed` — закрыто peer-соединение, `send` — ошибка отправки. `server` — вид сервера (`closed`, `stalled`, `consent`, `resumed` — канал на сервере ещё был жив, `none`). Выводятся только ненулевые пары |
| `mtdd_web_rtc_bridge_silence_seconds{reason}` | histogram | Сколько сервер молчал на канале по часам моста, когда мост его покинул. Границы как у `mtdd_web_rtc_channel_silence_seconds` |
| `mtdd_web_rtc_offers_total`, `mtdd_web_rtc_established_total` | counter | Принятые SDP offer и каналы WebRTC, ставшие транспортом сессии |
| `mtdd_web_rtc_returns_total` | counter | Каналы, установленные снова в сессии, у которой канал уже был |
| `mtdd_web_rtc_setup_failures_total{reason}` | counter | Ассоциации, не ставшие транспортом: `no_udp` (ни одной проверки STUN не дошло — UDP не проходит), `ice` (проверки шли, пара не выбрана), `dtls`, `sctp`, `closed` (мост закрыл), `protocol` (неверная проверка канала), `timeout`, `resumed` (мост вернулся на WebSocket раньше), `session_end` |
| `mtdd_web_rtc_ends_total{reason}` | counter | Завершения активного канала: те же причины плюс `consent` (выбранный путь перестал отвечать на проверки), `stalled` (`web.stall_seconds`). При продолжении по WebSocket или HTTPS v2 учитывается причина канала, при завершении всей сессии — `session_end` |
| `mtdd_web_rtc_fallbacks_total` | counter | Активные каналы, после потери которых сессия продолжилась по WebSocket или HTTPS v2 |
| `mtdd_web_rtc_paths_total{port}` | counter | Каналы по UDP-порту первого выбранного пути (`web.rtc_listen`) |
| `mtdd_web_rtc_path_moves_total` | counter | Переходы канала на другой путь без разрыва: смена NAT-порта, сети или нашего порта |
| `mtdd_web_rtc_channel_seconds{reason}` | histogram | Время жизни активного канала до конца, по собственной причине канала (до того, как отложенная причина станет `session_end`). Границы 3, 10, 30, 60, 300, 600, 1800, 3600 с |
| `mtdd_web_rtc_channel_down_bytes{reason}` | histogram | Сколько байт ушло клиенту по каналу (отдано в SCTP). Границы 8, 16, 32, 64, 256 КиБ, 1, 4, 16 МиБ: заморозка на ~15 КБ видна в бакетах 16–32 КиБ |
| `mtdd_web_rtc_channel_silence_seconds{reason}` | histogram | Сколько браузер молчал к концу канала: время с его последнего датаграммы (STUN или DTLS) по любому пути. Короткая тишина при `stalled` — браузер жив, а данные к нему не доходят (замерзание пути вниз); долгая — клиент пропал (фон, смена сети). Границы 1, 2, 5, 10, 15, 25, 35, 60 с |
| `mtdd_web_https_resumes_total` | counter | Переходы сессии v2 с WebSocket на HTTPS. Мост использует этот путь, если новые WebSocket не дают прогресса и `https` разрешён в `web.carriers` |
| `mtdd_web_https_returns_total` | counter | Сессии v2, вернувшиеся с HTTPS на новый WebSocket (фоновая проба моста) |
| `mtdd_web_session_shells` | gauge | Сессии во второй фазе ожидания (`web.idle_grace_seconds`): без потоков и очередей, ждут возврата моста. В `mtdd_web_sessions` не входят |
| `mtdd_web_session_shells_total` | counter | Сессии, перешедшие во вторую фазу после `web.reconnect_grace_seconds` без носителя |
| `mtdd_web_session_shell_returns_total{carrier}` | counter | Возвраты моста во второй фазе: `websocket` или `https`. Эти возвраты учитываются и обычными счётчиками возобновлений (`mtdd_web_ws_resumes_total`, `mtdd_web_resumes_total` и др.), как раньше |
| `mtdd_web_session_shell_ends_total{reason}` | counter | Оболочки, закончившиеся без возврата: `expired` (прошёл `web.idle_grace_seconds`), `evicted` (вытеснены лимитом оболочек или нехваткой памяти), `refused` (мост вернулся, но слота сессии нет), `other` (отключение пользователя, `DELETE`, ошибка протокола, остановка). Сам конец сессии считает и `mtdd_web_session_ends_total` |
| `mtdd_web_ws_rotations_total` | counter | Плановые замены WebSocket (`web.rotate_*` и ротация после замерзания); после замерзания мост переподключается как после обрыва, это считает `mtdd_web_ws_resumes_total` |
| `mtdd_web_native_tls_total` | counter | Соединения собственного TLS-входа WEB |
| `mtdd_web_h2_connections_total` / `mtdd_web_h2_connections` | counter / gauge | Из них выбравшие HTTP/2 (ALPN, `web.http2`): всего / открыто сейчас |
| `mtdd_web_websockets_total{via}` | counter | Открытые WebSocket-носители: `http1` — отдельным соединением, `h2` — потоком внутри HTTP/2 (RFC 8441) |
| `mtdd_web_websockets_h2` | gauge | WebSocket поверх h2, открытые сейчас; рядом с `mtdd_web_h2_connections` показывает, сколько сессий делят одно TCP |
| `mtdd_web_stalled_total` | counter | Сокеты транспорта WEB (WebSocket, `/down`, HTTPS), закрытые сервером как замерзшие (`web.stall_seconds`: нет ACK при идущих ретрансмитах или пробах нулевого окна) |
| `mtdd_web_stripe_sockets_total` | counter | WebSocket, присоединившиеся к сессии с расщеплением (`web.stripes`) |
| `mtdd_web_stripe_retired_total` | counter | Сокеты расщеплённых сессий, выработавшие свой объём (`web.stripe_kib_*`); закрываются кодом 4001 |
| `mtdd_web_stripe_frozen_total` | counter | Сокеты расщеплённых сессий, брошенные сервером: пакет, которого клиент ждал первым, не подтверждён за `web.stripe_resend_ms`; пакеты ушли по другим сокетам |
| `mtdd_web_session_ends_total{reason}` | counter | Завершённые сессии: `ws_closed`, `ws_error`, `ws_ping_timeout`, `ws_protocol`, `deleted`, `https_idle`, `revoked`, `protocol_error`, `shutdown`, `ws_stalled` (последний WebSocket сессии закрыт как замерзший, и мост не вернулся); серии появляются после первого события |
| `mtdd_web_decoy_requests_total` | counter | Запросы, переданные сайту-приманке |
| `mtdd_web_local_404_total` | counter | Запросы с подлинными учётными данными, получившие локальный 404 |
| `mtdd_web_local_404_reasons_total{reason}` | counter | Причины локального 404: `session_gone`, `bootstrap_spent`, `ws_taken`, `bad_request`, `leak` |
| `mtdd_web_ws_errors_total{cause}` | counter | Разбивка завершений `ws_error`: `reset` (ECONNRESET), `timeout` (ETIMEDOUT), `broken_pipe` (EPIPE), `read`, `write`, `hangup` (прочие EPOLLERR/HUP), `h2_stream` (локальный канал HTTP/2), `watch` (ошибка регистрации epoll), `other`. Успешное возобновление не считается завершением |
| `mtdd_web_session_gone_total{request}` | counter | Разбивка `session_gone` по запросам: `ws_4404` (новый мост, Upgrade и закрытие с кодом 4404), `ws_404`, `up`, `down`, `delete`, `other`. Повторы считаются отдельно |
| `mtdd_web_session_gone_origin_total{request,origin,tombstone}` | counter | Те же запросы `session_gone`, по происхождению токена и надгробию. `origin`: `local` — токен этого узла (или узла без `web.node_id`), `foreign` — другого узла кластера с общим ключом ([кластер](CONFIG.md#кластер-за-балансировщиком)). `tombstone`: `found` — реактор помнит конец этой сессии (надгробия хранятся 1 ч, до 16384 на реактор, старые вытесняются), `unknown` — не помнит (старше часа, перезапуск, другой реактор/узел или сессии не было). У `foreign` всегда `unknown` |
| `mtdd_web_session_gone_age_seconds{reason}` | histogram | Для запросов с `tombstone="found"`: сколько прошло от конца сессии до первого такого запроса (один раз на сессию), по причине конца (как в `mtdd_web_session_ends_total`). Границы 3, 10, 30, 60, 300, 600, 1800, 3600 с |
| `mtdd_web_resumes_total{carrier,why}` | counter | Продолжения сессии после потери носителя: `carrier` — новый носитель (`websocket` — то же, что `mtdd_web_ws_resumes_total`; `https` — то же, что `mtdd_web_https_resumes_total`), `why` — причина, по которой мост бросил прежний, из элемента подпротокола `tproxy-re.<why>.<s>` или заголовка `X-Resume-Why: <why>.<s>`: `stall` (uplink без подтверждения дольше `web.stall_seconds`), `silence` (тишина сервера `long_poll + 10` с), `error`, `closed` (сокет упал или закрылся), `online`, `visible` (страница вернулась в сеть или на передний план), `other` (неизвестная причина), `none` (мост не сообщил: старый мост, расщеплённые сокеты, неверный формат) |
| `mtdd_web_resume_silence_seconds{why}` | histogram | `s` из той же причины: сколько мост ничего не получал на прежнем носителе. Только сообщённые причины. Границы 1, 2, 5, 10, 15, 25, 35, 60 с |
| `mtdd_web_resume_gap_seconds{carrier}` | histogram | Перерыв по часам сервера: от потери последнего носителя сессии до нового. `0` — сервер ещё держал старый носитель (мост ушёл первым после своей проверки замерзания или тишины). Границы 0, 1, 2, 5, 10, 30, 60, 120 с |
| `mtdd_web_session_seconds{reason}` | histogram | Время жизни сессии от создания до конца, по причине конца. Границы 10, 60, 300, 900, 1800, 3600, 14400, 86400 с |
| `mtdd_web_ws_carrier_seconds{reason}` | histogram | Время жизни одиночного WebSocket-носителя сессии (не расщеплённые сокеты): причина как в `mtdd_web_session_ends_total` — сокет потерян, или `replaced` — его сменил новый носитель (ротация, продолжение, переход на HTTPS или канал WebRTC). Границы 3, 10, 30, 60, 300, 600, 1800, 3600 с |

Подробно о сессиях и причинах — в [web-proxy.md](web-proxy.md#сессия-и-потоки).

## Шейпинг медиа

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_shaping_limit_bytes_per_second{class,scope}` | gauge | Лимит правила, байт/с; `scope` — `user` или `total`; `0` — без лимита |
| `mtdd_shaping_burst_bytes{class}` | gauge | Запас правила, байт |
| `mtdd_shaping_active_users{class}` | gauge | Пользователи с активным соединением правила |
| `mtdd_shaping_heavy_users{class}` | gauge | Пользователи с тяжёлым соединением |
| `mtdd_shaping_light_bytes_per_second{class}` | gauge | Сколько за последнюю секунду передали лёгкие соединения |
| `mtdd_media_throttled_total`, `mtdd_media_upload_throttled_total` | counter | Остановки медиа-соединений лимитом (загрузка, выгрузка) |
| `mtdd_user_rate_active_connections{user}` | gauge | Активные соединения пользователя с лимитом |
| `mtdd_user_rate_heavy_connections{user,direction}` | gauge | Из них тяжёлые |
| `mtdd_user_rate_share_bytes_per_second{user,direction}` | gauge | Доля одного тяжёлого соединения пользователя, байт/с |

`class` — `media_download` или `media_upload`. Метрики `mtdd_user_rate_*`
выводятся, только пока у пользователя есть активное соединение с лимитом.
Правила — в [CONFIG.md](CONFIG.md#метрики-шейпинга).

## Middle-End по DC

Все метрики раздела имеют метку `dc`.

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_me_connected` | gauge | `1`, если есть хотя бы одно готовое соединение |
| `mtdd_me_first_reply_total{event}` | counter | Выборка первых ответов медиа-DC. Отсчёт от записи запроса в сокет (`sent`); интервалы `reply_lt_1s`, `reply_1_to_3s`, `reply_3_to_7s`, `reply_ge_7s`. `preferred_sibling` — выбор другого writer для новой сессии |
| `mtdd_me_lost_relay_closes_total{cause}` | counter | Закрытые сессии при потере ME: `endpoint_idle`, `endpoint_deadline`, `connection_failure`, `other_retirement` |
| `mtdd_me_output_total{event}` | counter | Переход на увеличенную очередь (`burst_entered`), её опустошение (`burst_drained`) и отказы по бюджету, лимиту или выделению памяти |
| `mtdd_me_output_limit_rejected_total{reason}` | counter | Первая причина отказа по лимиту очереди; сумма по причинам равна `limit_rejected` |
| `mtdd_me_output_extension_total{event}` | counter | Дополнительное расширение при `me_output_progress`: `entered` и `drained`. Запись в сокет не подтверждает чтение клиентом |
| `mtdd_user_me_output_total{user,event}` | counter | По профилю, без метки DC: `limit_rejected`, его подмножество `rate_paused_rejected`, а также `large_write` |
| `mtdd_me_connections` | gauge | ME-сокеты по всем реакторам |
| `mtdd_me_ready_reactors` | gauge | Реакторы, у которых есть готовое соединение с DC |
| `mtdd_me_pool_ready` | gauge | Готовые соединения пула |
| `mtdd_me_pool_target` | gauge | Целевой размер пула |
| `mtdd_me_pool_connections` | gauge | Устаревший синоним `mtdd_me_connections` |
| `mtdd_me_bound_clients` | gauge | Клиенты, привязанные к соединениям DC |
| `mtdd_me_waiting_clients` | gauge | Клиенты, ждущие ещё не готовое соединение DC |
| `mtdd_me_events_total{event}` | counter | События ME, если не 0: `connect_error`, `connect_timeout`, `handshake_error`, `handshake_timeout`, `peer_eof`, `socket_error`, `protocol_error`, `ping_timeout`, `deferred_failure`, `internal_error`, `wait_full` (клиент отклонён по `me_wait_limit`), `wait_timeout` (клиент не дождался готовности), `clients_lost` (клиент закрыт из-за падения writer'а) |
| `mtdd_me_scale_up_total`, `mtdd_me_scale_down_total` | counter | Расширения и сокращения пула |
| `mtdd_me_creation_failures_total` | counter | Неудачные открытия соединений (в том числе по бюджету) |
| `mtdd_me_writer_slots` | gauge | Слоты соединений DC на весь процесс — то, что ограничивает `me_connections_per_dc_total` |
| `mtdd_me_writer_cap_refusals_total` | counter | Соединения, не открытые из-за `me_connections_per_dc_total` |
| `mtdd_me_family_fallbacks_total` | counter | Переключения на другое семейство адресов (`me_ipv6`); если не 0 |
| `mtdd_me_pings_total{result}` | counter | Keepalive: `sent`, `pong`, `timeout`, `stalled` (нет PONG, но данные идут); если не 0 |
| `mtdd_me_ping_rtt_us` | gauge | Средний RTT keepalive по готовым соединениям с замером. После замены старый RTT сбрасывается; измеренный ноль отличается от отсутствия серии |
| `mtdd_me_reconnects_total` | counter | Переподключения; если не 0 |
| `mtdd_me_requests_total{result}` | counter | Запросы к ME: `success`, `failure`, `timeout`; если не 0 |
| `mtdd_me_ready_queue_depth` | gauge | Глубина очереди готовых к отправке клиентов |
| `mtdd_me_ready_queue_clients` | gauge | Клиенты в этой очереди |
| `mtdd_me_frames_queued_bytes` | gauge | Байты кадров в очереди на отправку |
| `mtdd_me_out_queued_bytes` | gauge | Байты в исходящем буфере сокетов |
| `mtdd_me_proxy_ans_total{result}` | counter | Ответы `RPC_PROXY_ANS`: `received` и принятые на отправку клиенту `delivered`. На активном DC публикуются и нули |
| `mtdd_me_proxy_ans_dropped_total{reason}` | counter | Отброшенные ответы: `unknown_client`, `other`. На активном DC публикуются и нули |
| `mtdd_me_proxy_ans_dropped_bytes_total{reason}` | counter | Байты отброшенных ответов по тем же причинам: трафик от Telegram, который не дошёл ни до кого. Доля потерь — отношение к `mtdd_me_rx_bytes_total` |
| `mtdd_me_last_proxy_ans_age_seconds` | gauge | Сколько секунд назад пришёл последний ответ; после первого ответа |
| `mtdd_me_control_frames{type}` | counter | Управляющие кадры от ME: `close_conn`, `close_ext`, `unknown`, `malformed`; если не 0 |
| `mtdd_me_rx_bytes_total`, `mtdd_me_tx_bytes_total` | counter | Байты сокетов ME; если не 0 |

`delivered` означает, что прокси обработал ответ для клиента, а не то,
что клиент прочитал данные. Разницу `received − delivered` сверяйте с
`mtdd_me_proxy_ans_dropped_total` за тот же интервал и по тому же signed DC.
При потере одного writer могут закрыться сразу многие сессии. Сумма
`mtdd_me_lost_relay_closes_total` по причинам и DC даёт число закрытий
`mtdd_relay_closes_total{reason="me_lost"}` в том же снимке.

`mtdd_me_first_reply_total` учитывает до восьми одновременных замеров на
writer. `sampled` — запрос попал в выборку, `skipped` — пропущен, `sent` —
записан в сокет ME, `censored` — замер завершён без пригодного результата.
`preferred_sibling` считает решения о выборе writer, а не ответы.

Для `mtdd_me_output_total` различайте нехватку бюджета (`budget_rejected`),
ошибку выделения памяти (`allocation_rejected`) и превышение лимита
(`limit_rejected`). Только последний счётчик разбивается по `reason`:

- `admission_ineligible`, `rate_paused`, `answer_too_large` — состояние
  соединения, пауза по скорости или размер ответа не допускают расширения;
- `no_progress`, `progress_ineligible`, `progress_expired` — нет подтверждения
  записи в сокет, условия не выполнены или замер устарел;
- `staging_headroom`, `staging_limit`, `compaction` — не хватает запаса,
  превышен предел или пока нельзя уплотнить буфер;
- `shaping_busy`, `shaping_revision`, `users_revision` — правила обновляются
  или изменились после замера; `unspecified` — причина не уточнена.

## Прямое подключение к DC

Используется только при `direct_fallback_enabled` (рекламный тег по этому
пути не передаётся). Метка `dc`.

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_direct_active` | gauge | Активные прямые соединения |
| `mtdd_direct_accepted_total` | counter | Установленные соединения (не попытки); если не 0 |
| `mtdd_direct_connect_fail_total` | counter | Неудачные подключения; если не 0 |
| `mtdd_direct_rx_bytes_total`, `mtdd_direct_tx_bytes_total` | counter | Байты; если не 0 |
| `mtdd_direct_budget_pauses_total` | counter | Паузы чтения DC→клиент по бюджету буферов; если не 0 |

## Реакторы (workers)

Значения одного реактора, не суммы: сумма может скрыть один реактор,
упёршийся в свой бюджет. Метка `worker`.

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_worker_budget_used_bytes`, `mtdd_worker_budget_limit_bytes` | gauge | Занятая часть и предел бюджета буферов реактора |
| `mtdd_worker_active_clients` | gauge | Клиенты реактора |
| `mtdd_worker_handshakes_pending` | gauge | Рукопожатия в работе |
| `mtdd_worker_heartbeat_age_ms` | gauge | Возраст последнего сигнала жизни реактора; растущее значение — реактор завис |
| `mtdd_worker_epoll_wait_total` | counter | Вызовы `epoll_wait` основного реактора, включая прерванные сигналом |
| `mtdd_worker_epoll_zero_timeout_total` | counter | Вызовы с нулевым таймаутом. Возможны при отложенной работе и при обработке очереди истёкших таймеров |
| `mtdd_worker_epoll_no_progress_total` | counter | События только `EPOLLOUT`, после которых запись по-прежнему включена, но объём очереди клиентского сокета не изменился или готовый ME не записал ни байта. Не включает отдельные сокеты backend и внутренний epoll WEB |
| `mtdd_worker_epoll_ctl_errors_total` | counter | Неудачные системные вызовы при смене маски основного реактора, включая исправленные повторной регистрацией |
| `mtdd_worker_loop_lag_seconds` | gauge | Опоздание последнего 150-мс тика обслуживания, в секундах (`mtdd_worker_housekeeping_lateness_ms` / 1000) |
| `mtdd_worker_rate_paused_clients` | gauge | Число клиентов с паузой по скорости хотя бы в одном направлении |
| `mtdd_worker_rate_resume_scanned_total` | counter | Сколько клиентских таймеров проверено для возобновления передачи, включая проверки после возврата предоплаты |
| `mtdd_worker_housekeeping_lateness_ms`, `mtdd_worker_housekeeping_lateness_max_ms` | gauge | Опоздание обслуживающего тика (150 мс): последнее и максимальное с запуска |

С меткой `worker` и `dc`:

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `mtdd_worker_me_connections`, `mtdd_worker_me_ready` | gauge | ME-соединения реактора и готовые из них |
| `mtdd_worker_me_read_armed` | gauge | Соединения, у которых сейчас включено чтение |
| `mtdd_worker_me_budget_paused` | gauge | Соединения с чтением, остановленным бюджетом |
| `mtdd_worker_me_paused_bound_clients` | gauge | Клиенты на остановленных соединениях |
| `mtdd_worker_me_budget_pauses_total`, `mtdd_worker_me_budget_resumes_total` | counter | Остановки и возобновления чтения |
| `mtdd_worker_me_pause_current_ms`, `mtdd_worker_me_pause_max_ms` | gauge | Возраст самой давней текущей паузы и максимальная пауза |
| `mtdd_worker_me_worst_writer_rtt_us` | gauge | Худший RTT соединения: последний PONG или возраст старейшего неотвеченного ping |
| `mtdd_worker_me_slow_writers` | gauge | Готовые соединения, помеченные медленными |
| `mtdd_worker_me_slow_evictions_total` | counter | Соединения, закрытые как медленные |

## API управления

`mtdd_api_requests_total{route,method,status}` (counter) — запросы к API.
`route` — шаблон маршрута (`/v1/users/{name}` и т. п.) или `unknown`;
`method` — `GET`, `POST`, `PATCH`, `DELETE`, `OTHER`; `status` — код ответа,
неизвестные коды учитываются как `500`. Выводятся только ненулевые серии.
