# Оптимизация CPU mtdd: аудит и передача другим агентам

Дата аудита: **2026-11-08**. Назначение: независимая проверка рекомендаций,
планирование отдельных экспериментов и последующая локальная реализация.

## 1. Цель, статус и границы

**Вывод: начинать с небольших изменений текущего epoll backend и проверки
автонастройки, а не с полного перехода на io_uring.** Один оставшийся расход
в кодировщике подтверждён микротестом; выигрыш всего прокси пока не измерен.

Цель — меньше CPU на единицу **успешно доставленного** трафика при сохранении
пропускной способности, p99, корректности протокола и бюджета памяти.
Меньший CPU из-за недоставленных данных или более сильного throttling не
считать оптимизацией.

Уровни доказательности:
- **Код:** механизм проверен по текущим исходникам, но его доля CPU неизвестна.
- **Микрозамер:** проверен отдельный синтетический участок, не весь relay.
- **Гипотеза:** эксперимент предложен, выигрыш не подтверждён.
- **История:** старый отчёт/комментарий; не профиль нынешнего бинарника.

Общий статус эффективности — **partially_verified**. Production-код во время
аудита не изменялся. SSH, деплой, рестарты служб, изменения sysctl/NIC/firewall,
внешние Telegram-пробы и чтение реальных конфигураций/секретов не выполнялись.
Этот файл сам по себе не разрешает такие действия: для них нужно отдельное
явное задание оператора. Не реализовывать все рекомендации одним патчем.

## 2. Идентичность исходников и выполненные проверки

База аудита: Git HEAD `e6b4c2b94d73f9498db2a85729c677fbbdaa2721`.
До аудита и после него tracked working tree был чистым. При дальнейшей работе
сначала перепроверить HEAD, diff и актуальность каждого механизма: номера строк
ниже относятся к этой базе, а не являются стабильными API.

Свежая локальная сборка:
- Каталог: `.local-build/cpu-audit-20261108/release/`.
- GCC 16.2.1, C++20, native glibc; OpenSSL 3.6.5.
- Библиотеки продукта: CMake Release, `-O3 -DNDEBUG`; санитайзеры и coverage OFF.
- Отдельные микротесты: `-O2 -DNDEBUG`, без `-march=native`.
- SHA-256 локального `mtdd`:
  `3c1764f8c4c4e71cfd9a448dcc85e7e6775bbd3a12316fd4f7be2c39899d4fd0`.

| Проверка | Результат |
|---|---|
| Release build | Успешно; есть предупреждения в существующих тестах, не zero-warning build |
| Основной CTest | 539 обнаружено: **535 passed, 4 skipped, 0 failed** |
| Installer Python tests | 65 всего: **62 passed, 3 skipped**; системная установка не выполнялась |
| Loadgen, Release + `LOADGEN_OPENSSL_AES=ON` | **43/44 passed**; один ME compatibility-тест падает |
| Изолированный повтор упавшего loadgen-теста | То же падение; см. CPU-00 |
| `bash -n` installer/static builder; `sh -n` извлечённого NETTUNE | Успешно, без запуска установки/сетевой настройки |
| ASan/UBSan в этом аудите | Не запускались; старые результаты не выдаются за новые |

Четыре пропуска CTest: один root-only тест владельца users-файла и три opt-in
Direct benchmark. Время выполнения suite не является замером capacity.

**Локальная native-сборка не равна публикуемому static-musl/mimalloc артефакту.**
Нельзя переносить коэффициенты микротестов на VPS без отдельной проверки.

## 3. Что уже оптимизировано

Не предлагать перечисленное как новую работу:
- No-op изменения epoll mask подавляются; event batch до 512 событий.
- Адаптивный accept burst, использование sockaddr из `accept4`, наследование
  TCP options от listener, пул объектов Client, отсутствие лишнего epoll DEL
  при обычном закрытии клиентского сокета.
- Отложенный общий flush запросов к каждому ME; подавление промежуточных
  EPOLLOUT-переходов; S2C-batching, объединение TLS records и попытка прямого
  send из batch до копирования в очередь.
- Fused transport/TLS encoder и однобуферный ME encoder; готовые кадры могут
  обходить reassembly accumulator. Однако owned `Message::data` ещё создаётся.
- Stateful EVP AES in-place; отдельные receive-варианты с разными input/output.
- IEEE CRC slicing-by-8; согласование CRC32C с ME и runtime-dispatch ускоренного
  x86 SSE4.2 CRC32C. SSE4.2 CRC32C не является заменой IEEE CRC32.
- Подготовка enabled secrets/HMAC pads на immutable user snapshot, buffered RNG.
- Шардированные по workers ME packet counters; ограниченная частота EOF sweep,
  reuse его scratch и отсутствие бессмысленных повторных output pumps.
- Публикуемый static Release уже использует `-O2 -DNDEBUG` и mimalloc по
  умолчанию: `tools/build-static.sh:108–113,337–340,396–397`.

Старые положительные и отрицательные эксперименты в `specs/` читать как историю.
Особенно не возвращать без новых оснований общий block pool, широкое dirty
accounting с проверочным полным обходом и искусственную паузу event loop.

## 4. Подтверждённые локальные микрозамеры

Оба теста выполнялись с `taskset -c 10`, одним прогревочным и семью измеряемыми
чередующимися раундами, по `CLOCK_PROCESS_CPUTIME_ID`. Частота CPU/governor не
фиксировалась; это не измерение production-узла, throughput или p99.

### 4.1. Рост накопленного S2C-batch

`src/protocol/fake_tls.cpp:758,824`: `reserve()` запрашивает capacity почти точно
под очередной суммарный размер. При добавлении многих сообщений в один batch
это вызывает повторный рост и перенос накопленного префикса. Геометрический
рост `vector` при обычном append не спасает, если перед ним делать tight reserve.

Тест вызывает **неизменённый** `send_transport_message()`. Альтернатива заранее
увеличивает capacity геометрически, с минимумом 4096 байт и максимумом 128 КиБ
только в эксперименте. Это не готовая политика для продукта.

Медиана времени **одного нового batch**, сообщения по 256 байт:

| Сообщений/batch | Текущий код, мкс | Эксперимент, мкс | Изменений capacity: сейчас → эксперимент |
|---:|---:|---:|---:|
| 1 | 0,153 | 0,163 | 1 → 1 |
| 8 | 1,418 | 1,107 | 8 → 1 |
| 64 | 19,156 | 8,824 | 64 → 4 |
| 256 | 240,716 | 72,594 | 256 → 6 |

На 64 сообщениях это около **−53,9% CPU кодирования данного batch**, не всей
ноды. В каждом измеряемом раунде было 200 batches. На 256 сообщениях сумма
размеров существующего префикса в моменты роста составила 8 489 625 против
125 885 байт на batch. Это **proxy потенциальной copy-work**, а не трассировка
реально скопированных allocator-ом байтов или перехват числа malloc.

Ограничения, обязательные для следующего агента:
- В тесте каждый batch имеет новый `Bytes out`. Production сохраняет capacity
  до 4 КиБ, поэтому строки 1/8 не описывают прогретый small-message путь.
- Для больших batches сценарий ближе к текущему release-after-batch поведению,
  но не учитывает сокеты, ME decode, backpressure и распределение клиентов.
- Полные wire bytes проверены на равенство **первого batch**, включая первый
  batch каждого раунда. Все последующие batches независимо не сравнивались;
  независимого decrypt/parse oracle в этом тесте нет.
- Выигрыш на static musl/mimalloc, RSS и стоимость удержания дополнительной
  capacity не измерены. Минимум 4 КиБ нельзя автоматически внедрять всем клиентам.

### 4.2. Поиск пользователя при применении snapshot

`include/mtdd/control.hpp:199–208`: users отсортированы, но `find()` линейный.
`src/runtime/state.cpp:48–70`: при изменении snapshot он вызывается для каждого
клиента, что даёт O(clients × users).

Медиана CPU для **20 000 успешных поисков** по равномерно выбранным именам:

| Пользователей | Линейный поиск, мс | `lower_bound`, мс |
|---:|---:|---:|
| 1 | 0,327 | 0,506 |
| 100 | 10,942 | 2,151 |
| 1000 | 105,691 | 5,973 |
| 10 000 | 1029,057 | 9,985 |

Проверялись наличие каждого результата и итоговая сумма generation. Исключены
создание snapshot, locks, auth, полный reactor и сетевой трафик. Выигрыш относится
к большим user sets и административным изменениям; при одном пользователе
альтернатива медленнее. Уже оптимизированный `sweep_user_policy` не переписывать:
он использует отдельный индекс и пропускает обход при отсутствии expiry/quota.

## 5. Очередь работ по коду

Приоритеты — порядок экспериментов, не классификация security severity.
Каждый пункт требует отдельного ограниченного diff, тестов и отчёта.

### CPU-00 — исправить совместимость loadgen с текущим handshake, P0 для замеров

- **Код:** `src/protocol/middle_end.cpp:212–218` предлагает CRC32C флагом `0x800`.
  `tools/loadgen/src/fake_me.cpp:435–440` отвергает любой ненулевой request flag.
  Падает `ProductCompat.FakeMeCompletesARealMiddleEndSession` на `pump()`.
- **Минимальный вариант:** mock принимает известное предложение, но отвечает
  flags=0, оставляя обе стороны на IEEE CRC32. Продукт этот fallback поддерживает.
  Добавление полноценного CRC32C в mock — отдельная задача, если нужен такой тест.
- **Не делать:** отключать capability в продукте ради устаревшего стенда,
  ослаблять CRC-проверки или удалять падающий compatibility-тест.
- **Приёмка:** RED на текущем тесте, затем все исходные 44 loadgen tests и новые
  regression-тесты проходят; отдельные случаи
  offer=0 и offer=0x800 с ответом 0, проверка последующих IEEE frames, сохранение
  строгого поведения на действительно неподдерживаемые параметры. Затем локальный
  loopback smoke с проверкой каждого payload, без реального Telegram.
- **Выигрыш CPU:** не заявляется; задача восстанавливает возможность измерять.

### CPU-01 — ограниченный геометрический рост S2C-batch, P1

- **Область:** `src/protocol/fake_tls.cpp:737–886`, budget/admission call sites
  в `src/runtime/me_relay.cpp`, `client_relay.cpp`, `direct.cpp`, профильные tests.
- **Предложение:** checked growth при нехватке capacity, с верхним пределом и
  учётом доступного relay budget. Сохранить pre-crypto allocation guarantee,
  alias guard и неизменность уже накопленного prefix.
- **Риски:** дополнительный slack, пропуск budget accounting, overflow, изменение
  поведения при allocation failure. Не резервировать maximum каждому клиенту.
- **Проверить:** complete/split frames, 1/8/64/256 сообщений, warm/cold buffer,
  TLS boundary 16 КиБ, quick ACK, prefix/aliasing, allocation failure, slow reader,
  FIN/half-close, точное списание памяти после drain/close.
- **Метрики:** capacity growth, allocations, CPU/useful GiB, p99, peak budget/RSS.
  Сначала отдельный микротест, затем relay; числа §4 не являются готовым GO.

### CPU-02 — удержание активно используемых bulk-буферов, P1-эксперимент

- **Код:** `client_relay.cpp:148–155` освобождает S2C-batch >4 КиБ после каждого
  flush. `middle_end.cpp:124–126,257–282,524` освобождает опустевший plaintext
  >64 КиБ; ME read может быть 256 КиБ (`runtime/internal.hpp:53`).
- **Предложение:** раздельно сравнить bounded retention ME plaintext и активных
  S2C-batches, с освобождением при простое/давлении. Это не общий block pool.
- **Важно:** нынешний `trim_idle_client()` не освобождает `s2c_batch`. Просто
  поднять threshold недостаточно: новая retained memory должна иметь lifecycle.
- **Риски:** рост памяти на тысячах idle sockets, пауза общих ME reads из-за
  бюджета, изменение явного протокольного контракта освобождения буфера.
- **Приёмка:** активная передача → простой → pressure → close; memory budget
  считается ровно один раз и возвращается к базе; нет новых overload/stalls.
  Измерять faults/allocations, но принимать по CPU/доставке/p99, а не faults alone.

### CPU-03 — batching logical-close/control frames, P1 при churn

- **Код:** `client_relay.cpp:404–425` → `me_relay.cpp:80–95,120–123`; также
  `me_connection.cpp:440–460`. Close frames могут отправляться по одному,
  хотя data requests уже используют pending-flush механизм.
- **Предложение:** для ready-session logical closes использовать bounded
  staging/существующий deferred flush; по возможности fixed-size control payload.
- **Риски:** порядок data/control, непрерывность CBC/sequence, starvation control.
  Нельзя продвинуть cipher state и затем молча выбросить encoded frame.
- **Приёмка:** send/close и allocations/close на normal disconnect bursts и
  orphan feedback раздельно; surviving-client p99, no leaks/no spin, failure
  очереди, revoke и shutdown. ME failure path не считать обычным close workload.

### CPU-04 — удешевить handshake, P2 по профилю

- **Код:** `client.cpp:499–501,624–682` и `fake_tls.cpp:612–624,690–692`:
  успешный ClientHello проверяется при выборе пользователя и затем повторно
  внутри FakeTLS. Подготовка keys/HMAC pads уже сделана.
- **Отдельный diff A:** private validated-record handoff с владением исходным
  record и привязкой к snapshot/generation; публичный `feed()` остаётся безопасным.
- **Отдельный diff B:** `crypto.cpp:155–169` создаёт EVP digest context на trial;
  `fake_tls.cpp:145–149` строит canonical input. Проверить reactor-local scratch
  и hashing нескольких spans вместо копии ClientHello. EVP copy может выделять
  provider state — не обещать allocation-free путь заранее.
- **Риски/тесты:** независимый security review; malformed/split/PQ, timestamp,
  replay, SNI, disabled/rotated/recreated users, trusted-record mismatch,
  first-match semantics и constant-time comparison. Никакого общего skip-auth flag.
- **Метрики:** CPU на успешный/неверный handshake при 1/10/100/1000 ключах,
  valid-first/last/invalid. Не распространять выигрыш на established traffic.

### CPU-05 — индексированный поиск пользователя, P2 при больших user sets

- **Область:** `UserSnapshot::find` и все создатели/потребители snapshot,
  прежде всего `runtime/state.cpp:48–70`; результаты в §4.2.
- **Предложение:** `lower_bound` по существующему sorted vector либо индекс
  на immutable snapshot. Сначала подтвердить sorted-инвариант всех production
  путей и ожидания embedder/test callers, а не только обычной загрузки JSON.
- **Приёмка:** empty/first/middle/last/missing, смена snapshot, disable/delete/
  recreate/rotation, сохранение revision/generation и ack/revocation semantics.
- **Граница:** не менять формат users/API и не обещать steady-relay CPU gain.

### CPU-06 — per-user counters при нескольких workers, P2 условно

- **Код:** `control/statistics.cpp:229–234`, `control.hpp:625–635` и payload
  call sites. Несколько reactors одной ссылки пишут общие атомарные byte counters.
- **Предложение:** profile-guided worker shards либо bounded event-local
  aggregation. Сравнить same-user и disjoint-user нагрузки при 1/2/4+ workers.
- **Риски:** quota reset/base arithmetic, отложенное применение квот, persistence,
  retired-user totals, потеря/двойной учёт. `memory_order_relaxed` сам по себе
  не устраняет cache-line contention. На одном worker этого выигрыша нет.

### CPU-07 — меньшие/более рискованные кандидаты, только после профиля

| Механизм | Куда смотреть | Условие и ограничение |
|---|---|---|
| Owned C2S message и outer scratch | `client.cpp:789–850`, `protocol/transport.cpp:63–114` | Сначала reuse outer `vector<Message>`; borrowed-view forwarding отдельным diff с owned fallback при pause/backpressure. Нельзя хранить span в переиспользуемый read buffer; сохранить batch-error ordering |
| Capacity accounting проходит все блоки | `io/byte_queue.cpp:43–48`, `runtime/maintenance.cpp:159–182` | Кэшировать точную сумму capacities, не логические bytes. Проверить moves/spare/clear/release/rollback и allocation failures независимым slow-sum oracle |
| Горячая публикация ME gauges обходит pool | `me_relay.cpp:202–231,261` | Инкрементальные totals/dirty publication только с сохранением корректных gauges при drain/failure/replacement |
| Drain telemetry делает global atomic RMW на visit | `runtime/drain.cpp:64–125` | Агрегировать deltas локально на sweep/worker; не менять EOF lifecycle ради счётчиков |
| Rate resumes сканирует весь список на ближайшем сроке | `runtime/policy.cpp:136–184` | Deadline-ordered resumes и reuse scratch; не менять fairness и своевременность unpause |
| Повторный idle trim/полный 1 Hz обход | `src/runtime.cpp:387–427`, `client_relay.cpp:489–507` | Проверить при больших idle populations; отделить нужные gauges/policy от no-op trim, не удалять учёт памяти вслепую |
| Pump budgets ограничивают clients, не суммарные bytes | `me_relay.cpp:234–260`, `client_relay.cpp:255–303`, `direct.cpp:266–277` | Это прежде всего p99/fairness задача; yielding может увеличить syscalls/CPU. Нужен явный no-new-input continuation |
| EVP вызывается на каждое добавление tiny message | `fake_tls.cpp:864–883` | Finalize/encrypt record одной операцией только при существенной доле профиля; pending plaintext, cleansing и continuous stream делают изменение рискованным |

Дополнительно: fallback DNS выполняется синхронно, а кэш хранит один host
(`runtime/fallback.cpp:121–133`, `io/socket.cpp:144–153`). При чередовании
персональных masking-доменов возможны cache thrash/задержки reactor. Рассматривать
bounded keyed/negative cache и async refresh как отдельную latency-задачу;
не ослаблять ограничения допустимых masking targets. CPU-выигрыш не измерен.

### CPU-08 — подобрать фактическое число ME writers, P2-эксперимент

`me_connections_per_dc=16` — ceiling **на signed DC и reactor**, не 16 сразу
открытых соединений. Pool растёт динамически; снижение неиспользуемого ceiling
ничего не экономит. `me_clients_per_writer` тоже влияет на фактический target.

В `specs/ideas.md:68–69` есть историческая заметка о −6–9% CPU/Gbit при ceiling
около 5. В этом аудите она не воспроизведена и не подтверждена свежими raw данными.
Проверить 3/5/8/16 при одинаковых workers/трафике только если ограничение реально
меняет live pool. Измерять CPU/GiB, очередь, RTT/PONG/last-answer, stall/reconnect
и p99. Не ухудшать изоляцию клиентов и не мигрировать активный CBC stream.

## 6. Автонастройка нод установщиком

Настройки ёмкости и балансировка нагрузки не тождественны снижению CPU.
Сравнивать суммарную host CPU-work, а не только PID или красоту графиков ядер.

### NODE-01 — CPU entitlement и workers, P1 для ограниченных служб

- `runtime/runtime_state.cpp:49–94,201–240`: auto workers используют
  `hardware_concurrency`, максимум 256, затем memory clamp. Иерархические
  cgroup v2 `cpu.max` / v1 CFS quota не учитываются.
- **Не допускать ложного вывода:** shipped GCC14/musl 1.2.5 library path обычно
  уже учитывает affinity/cpuset через `sched_getaffinity`. Native libc может
  вести себя иначе. Affinity-aware не значит quota-aware.
- Определять доступные CPU ID и quota отдельно, включая ancestor constraints;
  ресурсы службы могут отличаться от ресурсов installer shell. Сохранять explicit
  workers; выводить resolved count и результат pinning. Fractional quota rounding,
  SMT/NUMA и запас helpers — предмет проверки, а не универсальная формула.
- A/B нескольких worker counts: throttling `cpu.stat`, migrations/context
  switches, worker lateness/local budget, CPU/GiB и p99. На обычной VM без
  ограничений это не обязательно даёт резерв. Не добавлять CPUQuota ради
  искусственного снижения CPU и не закреплять IRQ вслепую.

### NODE-02 — effective RAM и admission, P1 при memory limits

- `install.sh:2719–2725`: отсутствующий budget = четверть host `MemTotal`,
  clamp 64 МиБ..1 ГиБ; existing key сохранён. При неудаче чтения RAM ключ не
  добавляется, binary default сейчас 256 МиБ. `MemoryMax`/memcg не учтены.
- Нужен service/ancestor memory envelope с запасом на non-relay RSS, sockets,
  allocator/replay/control. `global_buffer_bytes` не является полным RSS limit.
- Fresh installer не задаёт `max_connections`/`max_handshakes`; binary defaults
  равны 0 (unlimited). Предлагать/показывать осмысленные admission caps и
  ограничения tiny-node профиля; не приравнивать LimitNOFILE к capacity.
- Не переписывать ручные значения молча. Отличать installer defaults от overrides,
  предупреждать о старом слишком маленьком/несовместимом budget. Не заменять
  стабильный envelope случайным процентом текущего `MemAvailable`.
- Тесты: host RAM больше memcg; ancestor limits; missing/preserved key; failed
  RAM read; pressure/reclaim/reconnect; RSS + socket memory и успешная доставка.

### NODE-03 — RPS/RFS, P2 и аппаратно-зависимый эксперимент

- `install.sh:2923–2968`: для одной RX-очереди и >1 CPU zero masks/tables
  заменяются RPS mask **0..N−1** и RFS tables 32768. N — host `getconf` count,
  не список CPU и не quota. Многoочередные интерфейсы пропускаются.
- RPS может разгрузить одно RX-ядро, но добавляет enqueue/IPI/cache movement.
  Баланс softirq сам по себе не доказывает меньшую host CPU-work. В
  `specs/ideas.md:79` есть исторический отрицательный RPS/RFS эксперимент.
- Нужны режимы off/RPS/RPS+RFS, actual CPU IDs, учёт IRQ/RSS/NUMA и host policy.
  Не ограничивать shared NIC cpuset-ом только одного приложения вслепую.
- Измерять host CPU/GiB, per-core irq/softirq time, IPI/IRQ, drops, softnet
  pressure и p99. `/proc/softirqs` показывает вызовы, не время CPU.

### NODE-04 — NAPI/coalescing, P2, отдельно от RPS

- `install.sh:2943–2953` выставляет zero values в `napi_defer_hard_irqs=2`,
  `gro_flush_timeout=1000000` нс на default-route интерфейсах, включая multiqueue.
- Проверить stock/off и, например, 0,2/0,5/1 мс на конкретном NIC/kernel,
  не менять одновременно RPS, workers, IRQ и offloads. Hardware coalescing
  исследовать отдельно. Имеющийся комментарий про ~17% process CPU/Gbit на
  одной virtio-VM не является нынешним whole-host результатом.
- Крупнее batch может снижать IRQ cost, но добавлять timer/repoll work и latency.
  Это не постоянный idle busy loop и не требует `SO_BUSY_POLL` в приложении.
- Сохранить GRO/GSO/TSO и irqbalance без доказанной причины. Не включать
  `busy_poll`/`busy_read` как универсальное средство экономии CPU.

### NODE-05 — устойчивый opt-out и idempotence, P1 до host A/B

- `install.sh:3008–3009`: update безусловно enable/restart tuner, отменяя
  прежний `systemctl disable --now mtdd-nettune`.
- `install.sh:2939–2940`: raw `start` затирает restore journal. Последовательность
  start/start/stop может потерять rollback. Обычный systemd restart сначала
  вызывает stop: не утверждать, что каждый update теряет journal.
- Хранить persistent operator profile/opt-out, соблюдать его при update и
  сохранять ownership journal при повторном start. Не делать вывод «tuning off»
  только по состоянию mtdd: между службами нет lifecycle-связи `PartOf`.
- Fake-sysfs/systemctl tests: disabled-before-update, start/start/stop, restart,
  operator change after apply, upgrade journal, partial failures.

### NODE-06 — sysctl как явная host capacity policy, P2

- `install.sh:2807–2870`: файл `/etc/sysctl.d/99-mtdd-load.conf` переписывается
  и применяется на install/update. `cmd_uninstall:2127–2163` его не удаляет и
  действующие значения не восстанавливает.
- Описание «значения только повышаются» неверно для lowered orphan retries /
  FIN timeout. `tcp_fin_timeout` не является общим TIME_WAIT timeout;
  `tcp_tw_reuse=2` на соответствующих ядрах относится к loopback.
- Listener запрашивает максимум 4096 backlog (`src/runtime.cpp:248–252`),
  поэтому `somaxconn=16384` сам по себе не создаёт 16384 accept backlog.
- Отделить capacity knobs от CPU profile, журналировать before/applied/effective
  values, определить opt-out/uninstall policy. Не восстанавливать guessed
  defaults и не перезаписывать чужие изменения; удаление sysctl-файла не
  восстанавливает live values. Изменения host policy требуют согласования.

### NODE-07 — наблюдаемость и воспроизводимость, P2

- Default-route discovery требует `ip`, но он не обязателен для installer.
  Missing/read-only knobs и записи могут быть молча пропущены; active oneshot
  не гарантирует, что tuning реально применён. Policy routing/tunnel/underlay,
  поздние маршруты и hotplug не покрываются одним запуском после network-online.
- Показывать requested/old/effective/skipped/error по устройству и параметру.
  Тестировать missing ip/no default/partial RFS/read-only/renamed interface.
- Сначала обеспечить корректные on/off arms; автоматический hotplug-reapply
  не внедрять без решения о владении настройками shared NIC.

### BUILD-01 — флаги, allocator и происхождение бинарника, P3

- Не предлагать «включить Release» или «добавить mimalloc»: уже включены.
- Контролируемые O3/LTO/PGO/allocator A/B возможны позже. Нужны точные flags,
  версии и allocator в build manifest; изолированный dependency cache, чтобы
  не получить старые objects после изменения flags. Static lock/API gates
  сохранять, не отключать OpenSSL threads/locks ради результата.
- `-march=native` недопустим для общего переносимого release; отдельный
  hardware-targeted artifact требует самостоятельного решения/тестов.

## 7. io_uring: ожидаемый эффект и объём изменений

**Сейчас конкретный процент выигрыша неизвестен:** ring backend отсутствует,
свежего профиля target-ноды и matched epoll/io_uring A/B нет. Обещание ×2 или
«уберёт весь system CPU» необоснованно.

Если доля действительно устраняемой работы равна f, а её относительное
сокращение r, суммарная экономия при том же delivered workload равна f × r:

| Устраняемая доля исходного CPU | Сокращение этой части | Общая экономия |
|---:|---:|---:|
| 10% | 50% | 5% |
| 20% | 50% | 10% |
| 40% | 50% | 20% |

Это примеры арифметики, **не прогноз mtdd**. Весь kernel/system time нельзя
считать syscall overhead: TCP/IP, copy/fault, driver/virtio/softirq остаются.
Весь userspace тоже не исчезает: decrypt/CRC/reframe/encrypt/auth нужны дальше.
Обычный io_uring не превращает payload автоматически в zero-copy. `splice`
или kTLS не обходят необходимые FakeTLS/ME преобразования.

Где возможен резерв: batching операций разных FD, multishot accept/receive,
меньше readiness transitions. Замена только `epoll_wait` на poll CQEs с
сохранением прежних recv/send этот резерв в основном не использует.

Обязательный объём отдельного optional-backend эксперимента:
1. Feature/opcode/seccomp/resource probing и epoll fallback; проверка static
   build/liburing/kernel matrix. Один I/O owner на сокет.
2. Stable operation IDs/generations, сохранение Client/in-flight buffers до
   terminal completions, защита от CQE после close/cancel и reuse FD/Client.
3. Bounded worker-owned receive buffers с учётом provided/registered/in-flight
   memory в envelope. Нельзя выделить по большому read buffer каждому idle FD.
4. Корректная пауза admission/receive при budget/rate pressure, включая уже
   прилетевшие completions; сохранение приоритета/headroom общих ME reads.
5. Упорядоченные sends на TCP stream, partial writes, EAGAIN/errors. ByteQueue
   consume после подтверждённого completion, не submission. `send_zc` может
   удерживать данные до отдельного reuse notification.
6. Непрерывные CTR/CBC/sequence, порядок data/control, отсутствие destruction
   во время synchronous protocol callback. Active ME stream не мигрировать.
7. FIN tail → настоящий recv EOF → bounded drain, cancel/drain shutdown,
   revocation barrier, timers/wake/signals, SQ/CQ overflow и no-spin continuation.
8. Общий fairness budget на completions/bytes; подсчёт CPU kernel helpers тоже.

SQPOLL/busy polling не включать по умолчанию на CPU-constrained нодах:
дополнительный поток потребляет CPU и на 1–2 vCPU может сделать хуже. Меньший
PID CPU с переносом работы в kernel thread не является экономией host CPU.

Простой EPOLLET-переход тоже не бесплатен: текущие bounded/short-read early
exits опираются на level-triggered readiness. Без полного drain или явных
continuations возможны потерянные пробуждения. Не смешивать ET с первой волной.

## 8. Методика проверки и условия приёмки

Перед изменением зафиксировать operation, workload, baseline source/binary
hashes, flags/dependencies/allocator, correctness gates и бюджет эксперимента.
Для production-работ дополнительно нужна явная авторизация оператора.

Корректность:
- RED regression по нужной причине → минимальный GREEN diff → review.
- Focused tests, полная normal suite, отдельная ASan/UBSan с leak detection;
  protocol known-byte/differential tests и соответствующий loopback smoke.
- Failure/lifecycle cases: allocation/queue pressure, partial writes, slow
  receiver, paused FIN tail, shared ME isolation, revoke, reconnect и shutdown.
- Не ослаблять тесты, auth/replay, CRC/crypto или строгий memory accounting ради
  скорости. Не считать ранее собранные binaries доказательством текущего дерева.

Производительность:
- Совпадающие toolchain/flags/config/payload/concurrency/churn/seed; один фактор
  за раз. Не сравнивать Debug/ASan с Release и native baseline со static candidate.
- После прогрева минимум 7 чередующихся A/B раундов; медиана и разброс, не один
  удачный sample. Не запускать одновременно с тяжёлой сборкой/другим benchmark.
- ME и Direct раздельно: small messages, bulk/media, mostly idle, handshake
  churn, slow receivers/backpressure, bulk вместе с интерактивными клиентами.
- Считать CPU-seconds/useful verified GiB; для small messages и churn также
  CPU/успешную операцию. Фиксировать actual delivered rate, p50/p95/p99,
  ошибки/timeouts/reconnects, RSS/budget/kernel socket memory.
- Диагностика: send/recv/epoll_ctl, packet rate, alloc/free/faults/mmap,
  worker lateness, cgroup throttling, per-core IRQ/softirq и drops.
- PID user+system и host CPU — разные представления пересекающейся работы;
  **не складывать их**. Генератор/backend учитывать отдельно. Их saturation
  не является найденным пределом mtdd. Steal time — отдельное ограничение.
- Scrapes/watch logs, route/DC mix, IRQ/offloads и фоновые службы держать
  постоянными. Для NAPI/RPS фиксировать read-back каждого A/B arm.

Предлагаемые заранее фиксируемые performance gates, согласуемые до эксперимента:
CPU/useful GiB лучше минимум на 5% и больше шума; delivered throughput не хуже
2%, p99 не хуже 5%; нет новых integrity/errors/leaks/stalls. Дополнительная
retained memory — только явно ограниченная и согласованная. Correctness fix
может приниматься без CPU-выигрыша, но это другой тип результата. Отрицательный
эксперимент допустим; не менять критерии постфактум ради GO.

## 9. Рекомендуемый порядок и разделение задач

1. **CPU-00**, затем свежий небольшой loopback baseline. Старые loadgen capacity
   отчёты не подтверждают нынешний протокол/доставку; не называть стенд исправным
   только по rc оркестратора или числу TCP connects.
2. **CPU-01** отдельно. Сравнить также warm small-batch путь, который не покрыт
   положительным fresh-batch микрозамером.
3. **CPU-02** двумя независимыми вариантами; затем **CPU-03** на churn. Каждый
   кандидат сравнивается с последней принятой базой, а не с устаревшим деревом.
4. **NODE-05/07** как условие воспроизводимых on/off arms; затем NODE-01/02 по
   ограничениям deployment и NODE-03/04 раздельными авторизованными A/B.
5. **CPU-04/05/06/08** выбирать по реальному профилю и user/worker/workload mix.
   Не все пункты полезны типичной ноде с одной общей ссылкой.
6. **CPU-07, BUILD-01 и io_uring** только при измеренном остаточном bottleneck.

Не отдавать перекрывающиеся изменения в параллель без shared contract:
- CPU-01/02/03 касаются общих runtime/protocol buffers и flush paths.
- CPU-04 меняет security-sensitive handshake boundaries и требует отдельного
  независимого review.
- NODE-03/04/05/06/07 редактируют один `install.sh` и общий restore/profile state.
- Не проводить performance lanes одновременно на одной измеряемой машине.

У каждого агента: явные scope/out-of-scope, свой diff и отчёт. Сначала он читает
этот handoff и актуальные исходники; затем перепроверяет, не реализован ли пункт
уже. Не восстанавливать старые экспериментальные trees поверх текущего проекта.

## 10. Артефакты, команды и формат отчёта агента

Основной переносимый handoff — **этот файл**. Каталог `specs/` в исходном
workspace является symlink во внешнюю исследовательскую папку, поэтому документ
сохранён в обычном `docs/`. Не рассчитывать, что `specs/`, `.local-build/` и `/tmp`
автоматически окажутся у другого агента/клона.

Локальные raw результаты аудита, если они доступны:
```text
.local-build/cpu-audit-20261108/release-build.log
.local-build/cpu-audit-20261108/release-tests.log
.local-build/cpu-audit-20261108/installer-tests.log
.local-build/cpu-audit-20261108/loadgen-build.log
.local-build/cpu-audit-20261108/loadgen-tests.log
.local-build/cpu-audit-20261108/batch-growth.csv
.local-build/cpu-audit-20261108/user-lookup.csv
```

Временные исходники микротестов и подробные read-only reviews:
```text
/tmp/opencode/mtdd-cpu-batch-growth-bench.cpp
/tmp/opencode/mtdd-cpu-user-lookup-bench.cpp
/tmp/opencode/mtdd-cpu-runtime-audit.md
/tmp/opencode/mtdd-cpu-installer-audit.md
/tmp/opencode/mtdd-cpu-measurement-review.md
```
Это вспомогательные артефакты, не обязательные внешние зависимости реализации.
Если их нет, воспроизвести методику §4 с собственным проверяемым harness.
Существующие `tools/bench_fused_send.cpp` и `tests/support/fake_tls_fixture.hpp`
помогают построить сценарий, но первый benchmark не измеряет описанный
многосообщенческий fresh-batch growth автоматически.

Пример correctness-команд для **новых** каталогов; не перезаписывать сохранённый
baseline из этого аудита. Перед запуском проверить ресурсы и существование dirs:
```sh
cmake -S . -B .local-build/cpu-handoff/release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build .local-build/cpu-handoff/release -j1
ctest --test-dir .local-build/cpu-handoff/release --output-on-failure -j1

cmake -S . -B .local-build/cpu-handoff/asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMTDD_SANITIZE=ON
cmake --build .local-build/cpu-handoff/asan -j1
ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir .local-build/cpu-handoff/asan --output-on-failure -j1

cmake -S tools/loadgen -B .local-build/cpu-handoff/loadgen -G Ninja -DCMAKE_BUILD_TYPE=Release -DLOADGEN_OPENSSL_AES=ON
cmake --build .local-build/cpu-handoff/loadgen -j1
ctest --test-dir .local-build/cpu-handoff/loadgen --output-on-failure -j1

env -u MTDD_INSTALLER_INTEGRATION_BINARY TMPDIR=/tmp/opencode python3 -m unittest discover -s tests/unit -p installer_test.py
```

Последняя команда специально не включает системный installer integration binary:
используются offline/fake-filesystem проверки, а соответствующие opt-in tests
пропускаются. Не запускать сам installer/root tuning ради unit-проверки.

Минимальный отчёт выполняющего агента:
1. Task ID, базовый commit/source manifest, точные changed files и reversible diff.
2. Проверка исходной гипотезы: подтверждена/опровергнута/уже сделано, ссылки на код.
3. RED/GREEN команды и exit codes; discovered/passed/skipped/failed раздельно;
   warnings, ASan/UBSan и недоступные проверки без сокрытия.
4. Для performance: hashes/flags/config identity, workload, raw A/B rounds,
   медианы/разброс, delivered work, CPU/p99/memory/errors и цена изменения.
5. Независимый review, оставшиеся риски, GO/NO-GO, способ отката собственного diff.
6. `verified` / `partially_verified` / `not_verified` с явной областью: source,
   correctness, local performance и production проверяются отдельно.

Справочные первичные материалы:
- https://man7.org/linux/man-pages/man7/io_uring.7.html
- https://man7.org/linux/man-pages/man7/io_uring_sqpoll.7.html
- https://docs.kernel.org/networking/scaling.html
- https://docs.kernel.org/networking/napi.html
