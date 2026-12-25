# Локальный стенд mtdd

Linux x86-64 с SSE4.2, systemd user + cgroups v2, `taskset`, `flock`, CMake,
Ninja, g++, OpenSSL, zlib, GoogleTest и **локальный** `tools/loadgen`
(исключён из Git). Профили CPU в `ab.py` рассчитаны на 8 ядер с парами SMT
0/1, 2/3, …, 14/15. На другом стенде сначала проверьте `lscpu -e=CPU,CORE`
и замените списки CPU. Тесты не требуют доступа к Telegram.

## Сборка

Запускайте из корня проекта. Под старую версию нужна отдельная распакованная
копия: `build.sh` добавляет в неё `bench_connections`, если его не было.
Патч применяется только к копии локального генератора: согласование CRC32C
в тестовом ME, кэш синтетических ответов и проверочных данных, OpenSSL
вместо программных SHA/HMAC на клиенте. Патч также освобождает отправленный
префикс перед превышением лимита буфера ME: под непрерывной нагрузкой
очередь может ни разу не опустеть.

```bash
set -e
B="$PWD/.local-build/bench"
S="$PWD/tools/bench_suite"
mkdir -p "$B/src-v103" "$B/loadgen"
git archive 6fdfbc9 | tar -xf - -C "$B/src-v103"
cp -a tools/loadgen/{CMakeLists.txt,include,src} "$B/loadgen/"
patch -d "$B/loadgen" -p1 < "$S/loadgen.patch"
cmake -S "$S" -B "$B/tools" -G Ninja -DCMAKE_BUILD_TYPE=Release -DLOADGEN_DIR="$B/loadgen"
flock "$B/lock" cmake --build "$B/tools" -j2 --target mtload loadgen_fake_me
flock "$B/lock" bash "$S/build.sh" "$B/src-v103" "$B/v103"
flock "$B/lock" bash "$S/build.sh" . "$B/new"
flock "$B/lock" bash "$S/build-web.sh" "$B/src-v103" "$B/v103"
flock "$B/lock" bash "$S/build-web.sh" . "$B/new"
```

## Измерения

Для каждого прогона нужен новый каталог. Для повтора с тем же каталогом
результатов задайте новый `--tag`. `ab.py` берёт общую блокировку, проверяет
занятость CPU и доступную RAM и запускает все процессы одного замера в
группе с `MemoryMax=4G` (`6G` для `idle100k`), без swap. Лимит очередей
mtdd одинаковый — 512 МиБ. Слушатель метрик выключен, управляющий порт
выбирается на loopback. Для `idle100k` нужны `ulimit -Hn` выше 110000
и 7 ГиБ доступной памяти. Не запускайте `bench.py` напрямую.

```bash
for sc in hs1 hs2 hs4 hs8 hs_fixed relay_dl relay_ul tp100_1 tp1000_1 tp1000_2 echo100k base1 base8 idle100k; do
  python3 "$S/ab.py" --lock "$B/lock" --runs "$B/runs" --scenario "$sc" \
    v103="$B/v103/mtdd" new="$B/new/mtdd"
  python3 "$S/report.py" "$B/runs"
done
python3 "$S/ab.py" --lock "$B/lock" --runs "$B/runs" --scenario mixed --rounds 1 \
  v103="$B/v103/mtdd" new="$B/new/mtdd"
```

* `hsN` — замкнутый цикл (`--conns` на поток генератора): подключение, FakeTLS, obfuscated2, ответ ME на
  одно эхо и закрытие. Это скорость при заданной конкуренции, не доказанный
  абсолютный максимум. `hs_fixed` предлагает 7000 подключений/с.
* `relay_*` — 1 поток, 256 КиБ × 4 в полёте; `tp*` — 64 КиБ × 2.
  Каждый процесс ME обслуживает свой тестовый DC. Проверяйте `me_cores`,
  загрузку клиента и `sessions_ready`: при насыщении генератора или ME
  измерена нижняя граница пропускной способности. `echo100k` задаёт
  100 тыс. запросов/с, фактическое значение — `resp_per_s`.
* CPU — разница суммарного `schedstat` потоков **процесса mtdd** около
  границ окна генератора. RSS в `idle100k` фиксируется после трёх секунд
  на целевом числе сессий; `mixed` — 500 сессий, 30 мин, образцы каждые 5 с.
  Смотрите также `mtload.jsonl` с прогревом и `me*-report.json`. `report.py`
  берёт медианы, ошибки суммирует отдельно по источникам (не складывайте
  `hs failures` с `client errors`: возможен двойной учёт). Данные одного
  сценария сравниваются в порядке двух вариантов в `ab.json`.
* Для WEB выполните ниже три пары. `WebGateway` считает CPU реактора для
  256 МиБ в каждую сторону через WS с локальным DC без внешнего TLS.
  `WebSessions` требует kTLS: 6 клиентов, 3000 полных TLS 1.3 подключений,
  страница моста, создание сессии, HTTP/1.1 upgrade, ACK и первый пустой
  BATCH с проверкой pong. Это холодные сессии, без повторного использования билетов.

```bash
for variant in v103 new v103 new v103 new; do
  flock "$B/lock" systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 \
    env MTDD_BENCH=1 taskset -c 4,6,8,10,12,14 "$B/$variant/bench_web" \
    --gtest_filter=WebGateway.BenchmarkWebPathCpuPerGiB:WebSessions.ColdTls
done
```
