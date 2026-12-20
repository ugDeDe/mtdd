#!/usr/bin/env bash
# mtdd installer, updater, and interactive management launcher.
#
# Modes:
#   - fresh system + installer flags  -> install or update the service;
#   - installed system, no arguments  -> interactive management menu;
#   - management subcommand           -> non-interactive management action.
set -Eeuo pipefail
umask 077

readonly MTDD_BIN=/usr/local/bin/mtdd
readonly MTDD_CTL=/usr/local/bin/mtdd-ctl
readonly MTDD_CONF=/etc/mtdd/config.json
readonly MTDD_CREDS=/etc/mtdd/credentials.env
readonly MTDD_STATE=/var/lib/mtdd
readonly MTDD_METRICS_HISTORY="$MTDD_STATE/metrics-history.tsv"
readonly MTDD_UNIT=/etc/systemd/system/mtdd.service
readonly MTDD_SERVICE=mtdd.service
readonly MTDD_NETTUNE=/usr/local/bin/mtdd-nettune
readonly MTDD_NETTUNE_UNIT=/etc/systemd/system/mtdd-nettune.service
readonly MTDD_NETTUNE_SERVICE=mtdd-nettune.service
# WEB proxy: Caddy keeps the certificate and serves the decoy site, mtdd
# serves HTTPS on the proxy port itself with a copy of that certificate.
readonly MTDD_WEB_TLS=/etc/mtdd/web-tls
readonly MTDD_SITE=/var/lib/mtdd-site
readonly MTDD_CADDY_FILE=/etc/caddy/Caddyfile
readonly MTDD_CADDY_SNIPPET=/etc/caddy/mtdd.caddy
readonly MTDD_CERT_SYNC=/usr/local/bin/mtdd-webcert-sync
readonly MTDD_CERT_UNIT=mtdd-webcert-sync
readonly MTDD_TLS_MODULE_CONF=/etc/modules-load.d/mtdd-tls.conf
# BBR and fq pacing modules loaded by tune_kernel (absent when not used).
readonly MTDD_BBR_MODULE_CONF=/etc/modules-load.d/mtdd-bbr.conf
# Selfsteal (--selfsteal): the FakeTLS domain is this server's own; mtdd
# answers it with its own TLS (own_tls) and a copy of Caddy's certificate.
readonly MTDD_OWN_TLS=/etc/mtdd/own-tls
readonly MTDD_OWN_CERT_SYNC=/usr/local/bin/mtdd-owncert-sync
readonly MTDD_OWN_CERT_UNIT=mtdd-owncert-sync
MTDD_CADDY_DATA=${MTDD_CADDY_DATA:-/var/lib/caddy/.local/share/caddy}

repo=${MTDD_REPOSITORY:-ugDeDe/mtdd}
channel=main
channel_set=0
release_version=  # --version X.Y.Z: этот релиз main вместо последнего
domain=
ad_tag=
proxy_port=443
port_set=0
public_host=
public_port=
user_name=admin
user_set=0
output=/usr/local/bin/mtdd
base_url=
binary_only=0
modes=            # --modes ee,dd,web: what the server offers (users add: what the user may use)
modes_set=0
web_domain=       # --web-domain HOST: the WEB proxy's own domain (A record to this server)
acme_email=       # --acme-email: contact for Let's Encrypt (optional)
user_secret=      # --secret HEX: the user's secret instead of a random one
selfsteal=0       # --selfsteal: --domain is this server's own domain, served by mtdd (own_tls)
selfsteal_host=   # the own_tls domain after the inputs are known (empty: none)
selfsteal_state=  # for write_mode_config: 1 set own_tls, 0 remove it, empty keep

invocation_args=$#
command=
cargs=()
yes_flag=0

# ---------------------------------------------------------------------------
# Оформление: градиент, рамки, спиннер. Всё отключается само без терминала,
# через NO_COLOR (цвета) и MTDD_NO_ANIM=1 (анимации).
# ---------------------------------------------------------------------------
ui_color=0 ui_anim=0
bold= dim= reset=
accent= cyan= violet= green= yellow= red= gray=
if [[ -t 1 && ${TERM:-dumb} != dumb && ! ${NO_COLOR+x} ]]; then
    ui_color=1
    bold=$'\033[1m'; dim=$'\033[2m'; reset=$'\033[0m'
    accent=$'\033[38;5;45m'      # циан
    violet=$'\033[38;5;141m'
    green=$'\033[38;5;114m'
    yellow=$'\033[38;5;221m'
    red=$'\033[38;5;203m'
    gray=$'\033[38;5;245m'
    cyan=$accent
    if [[ -z ${MTDD_NO_ANIM+x} ]] && { [[ -t 0 ]] || { true </dev/tty; } 2>/dev/null; }; then
        ui_anim=1
    fi
fi

has_tty() { [[ -t 0 || -t 1 || -t 2 ]] && { : </dev/tty; } 2>/dev/null; }
die() { err "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "Не найдена необходимая команда: $1"; }

# Ширина строки в колонках терминала (корректно для кириллицы).
text_width() { printf '%s' "${1-}" | wc -L; }
pad() { # pad ТЕКСТ ШИРИНА — добить пробелами до ширины
    local text=${1-} width=$2 len
    len=$(text_width "$text")
    printf '%s' "$text"
    ((len < width)) && printf '%*s' $((width - len)) ''
    return 0
}

hr() { # градиентная линейка
    if ((ui_color)); then
        local shade
        for shade in 45 51 81 117 153 189; do
            printf '\033[38;5;%sm%s\033[0m' "$shade" '────────────'
        done
        printf '\n'
    else
        printf '%s\n' '────────────────────────────────────────────────────────────────────────'
    fi
}
line() { printf '  '; hr; }
section() {
    printf '\n  %s▌%s %s%s%s\n  ' "$violet" "$reset" "$bold" "$*" "$reset"
    hr
}
step() { printf '  %s›%s %s\n' "$accent" "$reset" "$*"; }
ok() { printf '  %s✔%s %s\n' "$green" "$reset" "$*"; }
warn() { printf '  %s▲%s %s\n' "$yellow" "$reset" "$*"; }
err() { printf '  %s✖%s %s\n' "$red" "$reset" "$*" >&2; }
kv() { # kv ПОДПИСЬ ЗНАЧЕНИЕ — выровненная пара
    printf '  %s' "$gray"
    pad "${1-}" 16
    printf '%s%s\n' "$reset" "${2-}"
}

banner() { # banner [ПОДЗАГОЛОВОК]
    local sub=${1-mtdd · MTProto / FakeTLS}
    local -a art=(
        '███╗   ███╗████████╗██████╗ ██████╗'
        '████╗ ████║╚══██╔══╝██╔══██╗██╔══██╗'
        '██╔████╔██║   ██║   ██║  ██║██║  ██║'
        '██║╚██╔╝██║   ██║   ██║  ██║██║  ██║'
        '██║ ╚═╝ ██║   ██║   ██████╔╝██████╔╝'
        '╚═╝     ╚═╝   ╚═╝   ╚═════╝ ╚═════╝'
    )
    printf '\n'
    if ((ui_color)); then
        local -a shades=(45 51 81 117 153 189)
        local row
        for row in "${!art[@]}"; do
            printf '  \033[38;5;%sm%s\033[0m\n' "${shades[row]}" "${art[row]}"
            ((ui_anim)) && sleep 0.015
        done
        printf '  %s%s%s\n' "$gray" "$sub" "$reset"
    else
        printf '  mtdd — %s\n' "$sub"
    fi
    printf '  '; hr
}

spin() { # spin [--quiet] ЗАГОЛОВОК КОМАНДА [АРГУМЕНТЫ…]
    local quiet=0
    if [[ ${1-} == --quiet ]]; then quiet=1; shift; fi
    local title=${1-}; shift
    local rc=0
    if ((!ui_anim)); then
        if "$@" 2>/dev/null 1>/dev/null; then return 0; else rc=$?; fi
        err "$title · ошибка (код $rc)"
        return $rc
    fi
    local log start=$SECONDS i=0 frame
    log=$(mktemp)
    "$@" >"$log" 2>&1 &
    local pid=$!
    local -a frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
    while kill -0 "$pid" 2>/dev/null; do
        frame=${frames[i]}
        printf '\r\033[2K  %s%s%s %s %s· %02d:%02d%s' \
            "$accent" "$frame" "$reset" "$title" "$dim" \
            $(((SECONDS - start) / 60)) $(((SECONDS - start) % 60)) "$reset" >/dev/tty
        i=$(((i + 1) % ${#frames[@]}))
        sleep 0.08
    done
    if wait "$pid"; then rc=0; else rc=$?; fi
    printf '\r\033[2K' >/dev/tty
    if ((rc == 0)); then
        ((quiet)) || ok "$title · $((SECONDS - start)) с"
    else
        err "$title · ошибка (код $rc)"
        sed 's/^/     /' "$log" >&2 || true
    fi
    rm -f -- "$log"
    return $rc
}

service_badge() { # цветная метка состояния службы
    local state
    state=$(systemctl is-active "$MTDD_SERVICE" 2>/dev/null || true)
    case $state in
        active) printf '%s●%s активна' "$green" "$reset" ;;
        activating|reloading) printf '%s●%s %s' "$yellow" "$reset" "$state" ;;
        failed) printf '%s●%s ошибка' "$red" "$reset" ;;
        *) printf '%s○%s %s' "$gray" "$reset" "${state:-нет}" ;;
    esac
}

usage() {
    cat <<'EOF'
mtdd — установка и управление MTProto-прокси

Использование:
  sudo bash install.sh [ПАРАМЕТРЫ]           Установка или обновление
  sudo mtdd-ctl                              Меню управления (после установки)
  sudo bash install.sh КОМАНДА [АРГУМЕНТЫ]   Управление без меню

Команды управления (требуют root):

  status                          Состояние службы, API и пулов ME
  service start|stop|restart      Действие над systemd-службой
  logs [N|follow]                 Журнал: последние N строк (по умолчанию 50) или поток
  users [list]                    Список пользователей
  users add ИМЯ [--secret HEX] [--modes СПИСОК]
                                  Создать пользователя (свой секрет, свои режимы) и показать ссылки
  users enable|disable ИМЯ        Включить или отключить пользователя
  users remove ИМЯ [--yes]        Удалить пользователя (без подтверждения с --yes)
  users rotate ИМЯ                Заменить секрет и показать новую ссылку
  users show ИМЯ                  Политики и статистика пользователя
  users devices ИМЯ               Устройства: платформа, DC, IP, подключено ли
  users set ИМЯ ПОЛЕ ЗНАЧЕНИЕ     Срок, квота, лимиты IP/скорости/устройств, canary, заметка, ad_tag,
                                  modes (ee,dd,web; none — все режимы сервера) · none — снять
  users reset-quota ИМЯ           Сбросить использованную квоту
  users audit [N]                 Последние N событий журнала аудита
  links [ИМЯ]                     Ссылки подключения (все или одного): ee, dd, WEB
  modes [СПИСОК]                  Режимы сервера: показать или сменить (ee,dd,web);
                                  для web: --web-domain ДОМЕН, для ee: --domain ДОМЕН
                                  [--selfsteal]
  web                             WEB-прокси: хосты, транспорт, TLS, сессии и потоки
  shaping                         Медиа-шейпинг: правила, источник, живая нагрузка
  shaping set ПРАВИЛО ПОЛЕ ЗНАЧ.  Изменить без перезапуска: media_download|media_upload,
                                  user_kbps|total_kbps|burst_kib|dcs (dcs: -2,-4 или all)
  shaping reset                   Вернуть правила из файла конфигурации
  suspects [МИН_СОВПАДЕНИЙ]       Подозрительные адреса: признаки, fraud score, отпечаток
  suspects json                   То же в JSON (для сбора с нескольких серверов)
  suspects block [МИН_SCORE]      Заблокировать в nftables адреса со score ≥ МИН_SCORE (по умолчанию 60)
  suspects unblock                Снять блокировку nftables
  rotate ИМЯ                      То же, что users rotate
  metrics [--watch]               Дашборд: соединения, буферы, ME/DC, RTT, IP, графики
  metrics all|ФИЛЬТР              Сырые метрики Prometheus (по умолчанию mtdd_)
  host АДРЕС [ПОРТ]               Сменить публичный адрес ссылок и перезапустить
  check-config                    Проверить конфигурацию бинарником
  update [--branch main|dev] [--version X.Y.Z]
                                  Обновить бинарник (то же, что повторная установка)
  uninstall [--yes]               Удалить прокси с сервера
  menu                            Меню управления

Настройка новой установки:

  --modes СПИСОК          Режимы через запятую (по умолчанию ee):
                            ee  — FakeTLS, маскировка под TLS чужого сайта
                            dd  — обфускация без TLS (для сетей без DPI-фильтрации)
                            web — WEB-прокси через свой домен и сайт (порт 443,
                                  ставит Caddy для сертификата и сайта-приманки)
  --domain HOST           Домен маскировки FakeTLS (для ee)
  --selfsteal             Домен FakeTLS — ваш (A-запись на сервер): его сайт отвечает
                          сам mtdd со своим сертификатом (own_tls). Caddy выпускает
                          сертификат на порту 80 и отдаёт сайт-приманку на loopback,
                          трафик через него не идёт
  --web-domain HOST       Свой домен WEB-прокси с A-записью на сервер (для web)
  --acme-email EMAIL      Почта для Let's Encrypt (необязательно)
  --secret HEX            Секрет первого пользователя (32 hex) вместо случайного
  --ad-tag HEX            Рекламный тег Telegram (32 hex), необязателен
  --port PORT             Порт прокси (по умолчанию 443)
  --user NAME             Первый пользователь (по умолчанию admin)
  --public-host HOST      Внешний IP или DNS (по умолчанию автоопределение)
  --public-port PORT      Внешний порт при NAT (по умолчанию --port)

Сборка и режим работы:

  --branch main|dev       Канал бинарника (по умолчанию main)
  --version X.Y.Z         Конкретный релиз main вместо последнего (откат, фиксация)
  --binary-only           Скачать бинарник без установки службы
  --output PATH           Путь для --binary-only
  --repo OWNER/REPO       Репозиторий релизов (по умолчанию ugDeDe/mtdd)
  --base-url URL          HTTPS-зеркало каталога релизов
  -h, --help              Показать справку

API: 127.0.0.1:9090. При обновлении пользователи и токен сохраняются;
--modes при обновлении меняет режимы (то же, что mtdd-ctl modes).
Ссылки подключения выводятся после установки и содержат секрет пользователя.
EOF
}

# Разбор аргументов: первый позиционный токен — подкоманда управления,
# остальные позиционные — её аргументы; флаги принадлежат установщику.
SUBCOMMANDS=" status service start stop restart logs users links modes web shaping suspects rotate metrics host check-config update uninstall menu help "
positional=()
while (($#)); do
    case $1 in
        --repo|--branch|--version|--domain|--ad-tag|--port|--public-host|--public-port|--user|--output|--base-url|--modes|--web-domain|--acme-email|--secret)
            (($# >= 2)) || die "Не указано значение для $1"
            case $1 in
                --repo) repo=$2 ;; --branch) channel=$2; channel_set=1 ;; --version) release_version=$2 ;;
                --domain) domain=$2 ;;
                --ad-tag) ad_tag=$2 ;; --port) proxy_port=$2; port_set=1 ;; --user) user_name=$2; user_set=1 ;;
                --public-host) public_host=$2 ;; --public-port) public_port=$2 ;;
                --output) output=$2 ;; --base-url) base_url=$2 ;;
                --modes) modes=$2; modes_set=1 ;; --web-domain) web_domain=$2 ;;
                --acme-email) acme_email=$2 ;; --secret) user_secret=$2 ;;
            esac
            shift 2 ;;
        --binary-only) binary_only=1; shift ;;
        --selfsteal) selfsteal=1; shift ;;
        --yes) yes_flag=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*)
            # У metrics свои ключи (--watch, --all, фильтр) — не трогаем их.
            if ((${#positional[@]})) && [[ ${positional[0]} == metrics ]]; then
                positional+=("$1")
                shift
            else
                die "Неизвестный параметр: $1 (справка: --help)"
            fi ;;
        *) positional+=("$1"); shift ;;
    esac
done
if ((${#positional[@]})); then
    command=${positional[0]}
    if [[ $SUBCOMMANDS != *" $command "* ]]; then
        die "Неизвестная команда: $command (справка: --help)"
    fi
    cargs=("${positional[@]:1}")
fi
[[ $command == update ]] && command= # обновление — это повторный запуск установщика
if [[ -n $command && $binary_only == 1 ]]; then
    die 'Команды управления несовместимы с --binary-only'
fi
[[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die 'Неверный репозиторий; используйте OWNER/REPO'

# ---------------------------------------------------------------------------
# Общие валидаторы (установщик и команда host)
# ---------------------------------------------------------------------------
valid_dns_name() {
    python3 - "$1" <<'PY'
import re
import sys
name = sys.argv[1]
labels = name.split('.')
ok = len(name) <= 253 and all(
    1 <= len(label) <= 63 and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', label)
    for label in labels
)
sys.exit(0 if ok else 1)
PY
}

valid_public_host() {
    python3 - "$1" <<'PY'
import ipaddress, re, sys
host = sys.argv[1]
try:
    valid = not ipaddress.ip_address(host).is_unspecified
except ValueError:
    valid = len(host) <= 253 and all(
        1 <= len(label) <= 63 and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', label)
        for label in host.split('.'))
sys.exit(0 if valid else 1)
PY
}

valid_port() {
    [[ $1 =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535))
}

valid_user_name() {
    [[ $1 =~ ^[A-Za-z0-9_.-]{1,64}$ ]]
}

valid_secret() {
    [[ $1 =~ ^[0-9a-fA-F]{32}$ ]]
}

# normalize_modes "web, ee" -> "ee,web": known names, no repeats, fixed order.
normalize_modes() {
    python3 - "${1-}" <<'PY'
import sys
names = [n.strip().lower() for n in sys.argv[1].replace(" ", ",").split(",") if n.strip()]
if not names or len(set(names)) != len(names) or any(n not in ("ee", "dd", "web") for n in names):
    sys.exit(1)
print(",".join(n for n in ("ee", "dd", "web") if n in names))
PY
}

has_mode() { [[ ",$1," == *",$2,"* ]]; }

# config_modes — the server's modes from the config ("modes", or the default:
# ee, plus web when web.enabled).
config_modes() {
    python3 - "$MTDD_CONF" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
modes = config.get("modes")
if not modes:
    modes = ["ee"] + (["web"] if (config.get("web") or {}).get("enabled") else [])
print(",".join(m for m in ("ee", "dd", "web") if m in modes))
PY
}

prompt() {
    local variable=$1 label=$2 fallback=${3-} answer
    has_tty || die "$label: требуется значение (укажите его параметром при запуске без терминала)"
    printf '  → %s%s: ' "$label" "${fallback:+ [$fallback]}" >/dev/tty
    IFS= read -r answer </dev/tty || die "Не удалось прочитать ответ: $label"
    printf -v "$variable" '%s' "${answer:-$fallback}"
}

confirm() { # confirm ВОПРОС -> 0 при подтверждении; без терминала — отказ
    local answer
    has_tty || return 1
    printf '  → %s [y/N]: ' "$1" >/dev/tty
    IFS= read -r answer </dev/tty || return 1
    [[ $answer == y || $answer == Y || $answer == да ]]
}

# ---------------------------------------------------------------------------
# Режим управления: доступ к локальному API и службе
# ---------------------------------------------------------------------------
mg_installed() {
    [[ -x $MTDD_BIN && -f $MTDD_CONF && -f $MTDD_CREDS ]]
}

mg_require_root() {
    ((EUID == 0)) || { err 'Требуются права root: запустите через sudo'; return 1; }
}

mg_require_install() {
    if [[ ! -f $MTDD_CONF || ! -f $MTDD_CREDS ]]; then
        err 'mtdd не установлен или установка неполная; выполните: sudo bash install.sh'
        return 1
    fi
}

mg_require_tools() {
    need curl
    need python3
    need systemctl
}

cfg_get() { # cfg_get КЛЮЧ [ПО_УМОЛЧАНИЮ]
    python3 - "$MTDD_CONF" "$1" "${2-}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
value = cfg.get(sys.argv[2], sys.argv[3])
print(value if value is not None else "")
PY
}

token_read() {
    local name token
    name=$(cfg_get api_token_env MTDD_API_TOKEN) || return 1
    [[ $name =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || return 1
    token=$(LC_ALL=C sed -nE "s/^(export +)?${name}=([[:graph:]]{32,512})$/\\2/p" "$MTDD_CREDS" | tail -1)
    [[ -n $token ]] || { err "В $MTDD_CREDS нет корректного $name"; return 1; }
    printf '%s' "$token"
}

api_request() { # api_request ФЛАГ_CURL|'' МЕТОД ПУТЬ [JSON-ТЕЛО]
    local flag=$1 method=$2 path=$3 body=${4-} token host port
    token=$(token_read) || return 1
    host=$(cfg_get control_host 127.0.0.1)
    port=$(cfg_get control_port 9090)
    [[ $host == 0.0.0.0 || $host == '::' || $host == '*' ]] && host=127.0.0.1
    [[ $host == *:* ]] && host="[$host]"
    local -a extra=()
    [[ -n $flag ]] && extra+=("$flag")
    if [[ -n $body ]]; then
        extra+=(-H 'Content-Type: application/json' -d "$body")
    elif [[ -z $flag && $method == POST ]]; then
        extra+=(-d '') # пустое тело действия: Content-Length: 0
    fi
    curl -sS --max-time 10 -X "$method" -H "Authorization: Bearer $token" \
        "${extra[@]}" "http://${host}:${port}${path}"
}

api() { # api МЕТОД ПУТЬ [JSON-ТЕЛО] — печатает тело ответа или завершается ошибкой
    api_request -f "$@"
}

api_try() { # как api, но без -f: тело ошибки сервера доступно вызывающему
    api_request '' "$@"
}

api_fields() { # api_fields JSON — краткая сводка ключевых полей data
    python3 -c '
import json, sys
raw = sys.stdin.read().strip()
if not raw:
    print("—")
    raise SystemExit
try:
    data = json.loads(raw).get("data", {})
except Exception:
    print(raw)
    raise SystemExit
keys = ("status", "ready", "revision")
parts = ["{}={}".format(key, data[key]) for key in keys if key in data]
print(" · ".join(parts) if parts else raw)
' <<<"${1-}"
}

api_endpoint() {
    local host port
    host=$(cfg_get control_host 127.0.0.1)
    port=$(cfg_get control_port 9090)
    [[ $host == 0.0.0.0 || $host == '::' || $host == '*' ]] && host=127.0.0.1
    printf 'http://%s:%s' "$host" "$port"
}

cmd_status() {
    local enabled health ready summary status_json
    enabled=$(systemctl is-enabled "$MTDD_SERVICE" 2>/dev/null || true)
    section 'mtdd · состояние'
    kv 'Служба' "$(service_badge) · автозапуск: ${enabled:-unknown}"
    health=$(api GET /v1/health 2>/dev/null) || health=
    ready=$(api GET /v1/ready 2>/dev/null) || ready=
    if [[ -z $health && -z $ready ]]; then
        kv 'API' "$(api_endpoint) · не отвечает"
        warn 'Служба может запускаться или завершилась с ошибкой; журнал: sudo install.sh logs 100'
        return 1
    fi
    kv 'API' "$(api_endpoint)"
    kv 'Режимы' "$( (config_modes 2>/dev/null || echo '?') | sed 's/,/, /g')"
    kv 'health' "$(api_fields "$health")"
    kv 'ready' "$(api_fields "$ready")"
    status_json=$(api GET /v1/status 2>/dev/null) || status_json=
    summary=$(printf '%s' "$status_json" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin).get("data", {})
except Exception:
    sys.exit(1)

def human(seconds):
    if not isinstance(seconds, int):
        return "?"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return "{}д {}ч {}м".format(days, hours, minutes)
    if hours:
        return "{}ч {}м".format(hours, minutes)
    if minutes:
        return "{}м {}с".format(minutes, secs)
    return "{}с".format(secs)

print("  Аптайм: {} · пользователей: {} (включено {})".format(
    human(data.get("uptime_seconds")), data.get("users_total", "?"),
    data.get("users_enabled", "?")))
print("  Соединений: {} · принято: {} · отклонено: {} · уникальных IP: {}".format(
    data.get("connections_active", "?"), data.get("connections_accepted_total", "?"),
    data.get("connections_rejected_total", "?"), data.get("unique_ips_active", "?")))
if data.get("hello_paced_total") or data.get("hello_paced_dropped_total"):
    print("  Придержка ServerHello (hello_pace, не ошибка): отложено {} · закрыто без ответа {}".format(
        data.get("hello_paced_total", 0), data.get("hello_paced_dropped_total", 0)))
me = data.get("me") or {}
dcs = me.get("dcs") or []
if dcs:
    rtts = [dc.get("ping_rtt_us", 0) / 1000.0 for dc in dcs
            if dc.get("connected") and dc.get("ping_rtt_us")]
    print("  ME/DC: {} из {} в сети · RTT {}".format(
        sum(1 for dc in dcs if dc.get("connected")), len(dcs),
        "{:.0f} ms".format(sum(rtts) / len(rtts)) if rtts else "—"))
') || summary=
    if [[ -n $summary ]]; then
        printf '%s\n' "$summary"
        local web_line
        web_line=$(api GET /v1/web 2>/dev/null | python3 -c '
import json, sys
try:
    web = json.load(sys.stdin)["data"]
except Exception:
    sys.exit(1)
if web.get("enabled"):
    stats = web.get("stats", {})
    print("  WEB: {} · сессий {} · потоков {}".format(", ".join(web.get("hosts", [])),
          stats.get("sessions_live", 0), stats.get("streams_live", 0)))
    if stats.get("h2_connections"):
        print("  WEB HTTP/2: соединений {} (всего {}) · WebSocket поверх h2 {} (всего {}, по HTTP/1.1 {})".format(
              stats.get("h2_live", 0), stats.get("h2_connections", 0), stats.get("websockets_h2_live", 0),
              stats.get("websockets_h2", 0), stats.get("websockets_h1", 0)))
' 2>/dev/null) || web_line=
        [[ -n $web_line ]] && printf '%s\n' "$web_line"
        metrics_record "$status_json"
        kv 'Метрики' 'sudo mtdd-ctl metrics · --watch — живой режим с графиками'
        return 0
    fi
    warn 'Не удалось получить /v1/status'
    return 1
}

cmd_service() {
    local action=${1-}
    case $action in
        start|stop|restart) ;;
        *) err 'Использование: install.sh service start|stop|restart'; return 1 ;;
    esac
    systemctl "$action" "$MTDD_SERVICE" || { err "systemctl $action завершился с ошибкой"; return 1; }
    ok "Служба: systemctl $action выполнен · состояние: $(systemctl is-active "$MTDD_SERVICE" 2>/dev/null || echo unknown)"
}

cmd_logs() {
    need journalctl
    local arg=${1:-50}
    case $arg in
        follow|f|-f)
            step 'Журнал в реальном времени (Ctrl+C — выход)…'
            journalctl -u "$MTDD_SERVICE" -f --no-pager ;;
        ''|*[!0-9]*)
            err 'Использование: install.sh logs [ЧИСЛО|follow]'; return 1 ;;
        *)
            journalctl -u "$MTDD_SERVICE" -n "$arg" --no-pager ;;
    esac
}

cmd_users_list() {
    local out
    out=$(api GET /v1/users 2>/dev/null) || { err 'Не удалось получить список пользователей'; return 1; }
    printf '%s' "$out" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)["data"]
except Exception:
    sys.exit(1)
users = data["users"]
print("  Пользователей: {} · ревизия: {}".format(len(users), data.get("revision", "?")))
if not users:
    sys.exit(0)
print("  {:<20} {:<4} {:>10} {:>12} {:>16}".format("Имя", "Вкл", "Соединений", "Уникальных IP", "Устройств сейчас"))
for u in users:
    stats = u.get("stats", {})
    limit = u.get("max_devices")
    devices = str(stats.get("devices_connected", 0)) + ("" if limit is None else " / " + str(limit))
    print("  {:<20} {:<4} {:>10} {:>12} {:>16}".format(
        str(u.get("name", "?")), "да" if u.get("enabled") else "нет",
        str(stats.get("active_connections", 0)), str(stats.get("unique_ips_active", 0)), devices))
' || { err 'Не удалось разобрать список пользователей'; return 1; }
}

print_user_link() { # print_user_link ИМЯ — печатает ссылку из API
    local name=$1 response
    response=$(api GET "/v1/users/$name/links" 2>/dev/null) \
        || { err "Не удалось получить ссылку для $name"; return 1; }
    printf '%s' "$response" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)["data"]
except Exception:
    sys.exit(1)
links = data.get("links", {})
mark = "" if data.get("enabled") else " (disabled)"
print("  {}{}".format(data.get("name", "?"), mark))
ee = links.get("ee") or ({"telegram": links["telegram"], "native": links.get("native", "")}
                         if links.get("telegram") else None)
groups = [("ee", ee), ("dd", links.get("dd"))] + [("WEB", web) for web in links.get("web", [])]
shown = False
for label, group in groups:
    if group:
        shown = True
        print("    {:<4} {}".format(label, group.get("telegram", "")))
        print("    {:<4} {}".format("", group.get("native", "")))
if not shown:
    print("    нет ссылок: у пользователя нет ни одного включённого на сервере режима")
' || { err "Не удалось разобрать ссылку для $name"; return 1; }
}

cmd_users_add() { # cmd_users_add ИМЯ — с --secret HEX и --modes СПИСОК, если заданы
    local name=$1 response secret body list=
    valid_user_name "$name" || { err 'Имя: 1–64 символа A–Z, a–z, 0–9, _ . -'; return 1; }
    if [[ -n $user_secret ]] && ! valid_secret "$user_secret"; then
        err 'Секрет: 32 шестнадцатеричных символа'
        return 1
    fi
    if [[ -n $modes ]]; then
        list=$(normalize_modes "$modes") || { err 'Режимы: список из ee, dd, web через запятую'; return 1; }
    fi
    body=$(NAME=$name SECRET=${user_secret,,} MODES=$list python3 -c '
import json, os
body = {"name": os.environ["NAME"]}
if os.environ["SECRET"]:
    body["secret"] = os.environ["SECRET"]
if os.environ["MODES"]:
    body["modes"] = os.environ["MODES"].split(",")
print(json.dumps(body))')
    response=$(api POST /v1/users "$body" 2>/dev/null) \
        || { err "Не удалось создать $name (уже существует?)"; return 1; }
    secret=$(printf '%s' "$response" | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"].get("secret", ""))') || secret=
    [[ -n $secret ]] && warn "Секрет $name (показывается один раз): $secret"
    print_user_link "$name"
    warn 'Ссылка содержит секрет. Передавайте её только этому пользователю.'
}

cmd_users_set_enabled() {
    local name=$1 value=$2 verb=$3
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    api PATCH "/v1/users/$name" "{\"enabled\":$value}" >/dev/null 2>&1 \
        || { err "Не удалось изменить $name (нет такого пользователя?)"; return 1; }
    ok "Пользователь $name: $verb · активные сессии отозваны"
    [[ $value == true ]] || warn 'Отключённый пользователь не может подключаться до включения'
}

cmd_users_remove() {
    local name=$1 force=${2-}
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    if [[ $force != --yes && $yes_flag != 1 ]]; then
        confirm "Удалить пользователя $name? Ссылка перестанет работать" \
            || { warn "Удаление $name отменено"; return 1; }
    fi
    api DELETE "/v1/users/$name" >/dev/null 2>&1 \
        || { err "Не удалось удалить $name (нет такого пользователя?)"; return 1; }
    ok "Пользователь $name удалён, сессии отозваны"
}

cmd_users_rotate() {
    local name=$1
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    api POST "/v1/users/$name/rotate-secret" '{}' >/dev/null 2>&1 \
        || { err "Не удалось заменить секрет $name (нет такого пользователя?)"; return 1; }
    ok "Секрет $name заменён; старая ссылка больше не работает"
    print_user_link "$name"
    warn 'Передайте пользователю новую ссылку.'
}

# ---------------------------------------------------------------------------
# Политики пользователей: срок, квота, лимиты, заметка, журнал аудита
# ---------------------------------------------------------------------------
policy_body() { # policy_body ПОЛЕ ЗНАЧЕНИЕ — печатает JSON-тело PATCH или причину отказа (код 1)
    python3 - "${1-}" "${2-}" <<'PY'
import datetime
import json
import re
import sys
from decimal import Decimal

field, raw = sys.argv[1], sys.argv[2].strip()
CLEAR = ("", "none", "null", "off", "-", "нет")
UNITS = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}
INT63 = 2 ** 63 - 1


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


def parse_size(text):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(?:([kmgt])(?:i?b)?|b)?", text, re.I)
    if not m:
        fail("Неверный размер «{}»: примеры 500M, 10G, 1T или число байт".format(text))
    number = Decimal(m.group(1)) * UNITS[(m.group(2) or "").lower()]
    if number != number.to_integral_value():
        fail("Размер должен быть целым числом байт")
    value = int(number)
    if value > INT63:
        fail("Слишком большой размер")
    return value


def parse_expiry(text):
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            datetime.date.fromisoformat(text)
        except ValueError:
            fail("Нет такой даты: " + text)
        return text + "T23:59:59Z"
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})", text)
    if not m:
        fail("Дата: ГГГГ-ММ-ДД, RFC 3339 (2030-01-01T00:00:00Z) или none для снятия срока")
    try:
        datetime.date.fromisoformat(m.group(1))
        ok = int(m.group(2)) < 24 and int(m.group(3)) < 60 and int(m.group(4)) < 60
        zone = m.group(6)
        if zone[0] in "+-":
            ok = ok and int(zone[1:3]) < 24 and int(zone[4:6]) < 60
    except ValueError:
        ok = False
    if not ok:
        fail("Некорректная дата или время: " + text)
    return text.upper()


if field == "expires_at":
    value = None if raw.lower() in CLEAR else parse_expiry(raw)
elif field == "data_quota_bytes":
    value = None if raw.lower() in CLEAR else parse_size(raw)
    if value is not None and value < 1:
        fail("Квота должна быть не меньше 1 байта")
elif field in ("rate_limit_up_bytes_per_sec", "rate_limit_down_bytes_per_sec"):
    value = None if raw.lower() in CLEAR else parse_size(raw)
    if value is not None and value < 1024:
        fail("Лимит скорости должен быть не меньше 1K (1024 байт/с)")
elif field in ("media_rate_limit_up_bytes_per_sec", "media_rate_limit_down_bytes_per_sec"):
    # none — как в shaping конфига; 0 — без личного медиа-лимита (общий total_kbps действует).
    value = None if raw.lower() in CLEAR else parse_size(raw)
    if value is not None and 0 < value < 1024:
        fail("Медиа-лимит: 0 (без лимита) или не меньше 1K (1024 байт/с)")
elif field == "max_unique_ips":
    if raw.lower() in CLEAR:
        value = None
    else:
        if not re.fullmatch(r"\d{1,10}", raw) or not 1 <= int(raw) <= 2 ** 32 - 1:
            fail("Лимит IP: целое число от 1 до 4294967295 или none")
        value = int(raw)
elif field == "canary":
    lowered = raw.lower()
    if lowered in ("true", "yes", "on", "1", "да"):
        value = True
    elif lowered in ("false", "no", "off", "0", "нет") or lowered in CLEAR:
        value = False
    else:
        fail("canary: true или false")
elif field == "max_devices":
    if raw.lower() in CLEAR:
        value = None
    else:
        if not re.fullmatch(r"\d{1,7}", raw) or not 1 <= int(raw) <= 1000000:
            fail("Лимит устройств: целое число от 1 до 1000000 или none")
        value = int(raw)
elif field == "ad_tag":
    if raw.lower() in CLEAR:
        value = None
    else:
        value = raw.lower()
        if not re.fullmatch(r"[0-9a-f]{32}", value) or set(value) == {"0"}:
            fail("ad_tag: 32 шестнадцатеричных символа (не все нули) или none")
elif field == "modes":
    if raw.lower() in CLEAR + ("all", "все"):
        value = None
    else:
        names = [n.strip().lower() for n in raw.replace(" ", ",").split(",") if n.strip()]
        if not names or len(set(names)) != len(names) or any(n not in ("ee", "dd", "web") for n in names):
            fail("Режимы: список из ee, dd, web через запятую или none (все режимы сервера)")
        value = [n for n in ("ee", "dd", "web") if n in names]
elif field == "note":
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        fail("Заметка содержит некорректные символы")
    if len(raw) > 256:
        fail("Заметка: не более 256 символов")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        fail("Заметка не должна содержать управляющие символы")
    value = raw
else:
    fail("Неизвестное поле: " + field)
print(json.dumps({field: value}, ensure_ascii=True, separators=(",", ":")))
PY
}

api_check() { # api_check ОТВЕТ — 0 если {"ok":true}; иначе печатает сообщение сервера и возвращает 1
    printf '%s' "${1-}" | python3 -c '
import json, sys
raw = sys.stdin.read()
try:
    doc = json.loads(raw)
except Exception:
    print("  ответ сервера не разобран" if raw.strip() else "  пустой ответ сервера", file=sys.stderr)
    sys.exit(1)
if doc.get("ok") is True:
    sys.exit(0)
error = doc.get("error") or {}
print("  {}: {}".format(error.get("type", "error"), error.get("message", "неизвестная ошибка")), file=sys.stderr)
sys.exit(1)
'
}

cmd_users_set() { # cmd_users_set ИМЯ ПОЛЕ ЗНАЧЕНИЕ — изменить одно поле политики
    local name=${1-} field=${2-} value=${3-} body response msg
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    body=$(policy_body "$field" "$value" 2>&1) || { err "$body"; return 1; }
    response=$(api_try PATCH "/v1/users/$name" "$body" 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    msg=$(api_check "$response" 2>&1) || { err "Не удалось изменить $name:${msg}"; return 1; }
    ok "Пользователь $name: $field обновлён"
}

cmd_users_action() { # cmd_users_action ИМЯ enable|disable|reset-quota
    local name=${1-} action=${2-} response msg
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    response=$(api_try POST "/v1/users/$name/$action" 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    msg=$(api_check "$response" 2>&1) || { err "Не удалось выполнить $action для $name:${msg}"; return 1; }
    case $action in
        enable) ok "Пользователь $name включён" ;;
        disable) ok "Пользователь $name отключён · активные сессии отозваны" ;;
        reset-quota) ok "Использованная квота $name сброшена" ;;
        *) ok "Пользователь $name: $action выполнен" ;;
    esac
}

cmd_users_show() { # cmd_users_show ИМЯ — подробности и политики
    local name=${1-} response rows label value
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    response=$(api_try GET "/v1/users/$name" 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    api_check "$response" 2>/dev/null || { err "Не удалось получить $name:$(api_check "$response" 2>&1 || true)"; return 1; }
    rows=$(printf '%s' "$response" | python3 -c '
import datetime
import json
import sys

doc = json.load(sys.stdin)
data = doc.get("data") or {}
user = data.get("user") or {}
stats = user.get("stats") or data.get("stats") or {}


def size(n):
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return "{} B".format(int(value)) if unit == "B" else "{:.1f} {}".format(value, unit)
        value /= 1024


def expiry(v):
    if v is None:
        return "бессрочно"
    text = str(v)
    try:
        when = datetime.datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=datetime.timezone.utc)
        mark = " · истёк" if when < datetime.datetime.now(datetime.timezone.utc) else ""
        return "{}{}".format(text.replace("T", " ").replace("Z", " UTC"), mark)
    except ValueError:
        return text


def quota(limit, used):
    if limit is None:
        return "без лимита" + (" · использовано {}".format(size(used)) if used is not None else "")
    if used is None:
        return size(limit)
    return "{} / {} ({:.0f}%)".format(size(used), size(limit), 100.0 * used / limit if limit else 0)


def rate(v):
    return "без лимита" if v is None else size(v) + "/s"


def media_rate(v):
    if v is None:
        return "по конфигу (shaping)"
    return "без личного лимита" if v == 0 else size(v) + "/s"


used = user.get("quota_used_bytes", data.get("quota_used_bytes", stats.get("quota_used_bytes")))
rows = [
    ("Имя", user.get("name", "?")),
    ("Состояние", "включён" if user.get("enabled") else "отключён"),
    ("Срок действия", expiry(user.get("expires_at"))),
    ("Квота трафика", quota(user.get("data_quota_bytes"), used)),
    ("Лимит IP", "без лимита" if user.get("max_unique_ips") is None else str(user["max_unique_ips"])),
    ("Лимит устройств", "без лимита" if user.get("max_devices") is None else str(user["max_devices"])),
    ("Ловушка (canary)", "да — каждое подключение считается подозрительным" if user.get("canary") else "нет"),
    ("Скорость ↑", rate(user.get("rate_limit_up_bytes_per_sec"))),
    ("Скорость ↓", rate(user.get("rate_limit_down_bytes_per_sec"))),
    ("Медиа ↑", media_rate(user.get("media_rate_limit_up_bytes_per_sec"))),
    ("Медиа ↓", media_rate(user.get("media_rate_limit_down_bytes_per_sec"))),
    ("Макс. соединений", "без лимита" if user.get("max_connections") is None else str(user["max_connections"])),
    ("Заметка", user.get("note") or "—"),
    ("Свой ad_tag", user.get("ad_tag") or "общий"),
    ("Режимы", ", ".join(user["modes"]) if user.get("modes") else "все режимы сервера"),
    ("Соединений", str(stats.get("active_connections", 0))),
    ("Уникальных IP", str(stats.get("unique_ips_active", 0))),
    ("Устройств", "{} подключено · {} за 15 мин".format(stats.get("devices_connected", 0), stats.get("devices", 0))),
]
for label, value in rows:
    print("{}\t{}".format(label, str(value).replace("\n", " ")))
') || { err "Не удалось разобрать данные $name"; return 1; }
    section "Пользователь · $name"
    while IFS=$'\t' read -r label value; do
        kv "$label" "$value"
    done <<<"$rows"
    cmd_users_devices "$name" quiet
}

cmd_users_devices() { # cmd_users_devices ИМЯ [quiet] — ключи устройств: платформа, DC, IP
    local name=${1-} quiet=${2-} response
    valid_user_name "$name" || { err 'Неверное имя пользователя'; return 1; }
    response=$(api_try GET "/v1/users/$name/devices" 2>&1) \
        || { [[ -n $quiet ]] && return 0; err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    api_check "$response" 2>/dev/null || { [[ -n $quiet ]] && return 0; err "Не удалось получить устройства $name:$(api_check "$response" 2>&1 || true)"; return 1; }
    [[ -n $quiet ]] || section "Устройства · $name"
    printf '%s' "$response" | python3 -c '
import json, sys
data = json.load(sys.stdin).get("data") or {}
keys = data.get("keys") or []
print()
print("  Подключено сейчас: {} · за 15 мин: {}".format(data.get("devices_connected", 0), data.get("devices", 0)))
if not keys:
    print("  Устройств нет")
    sys.exit(0)


def ago(seconds):
    seconds = int(seconds)
    if seconds < 60:
        return "{} с назад".format(seconds)
    if seconds < 3600:
        return "{} мин назад".format(seconds // 60)
    return "{} ч назад".format(seconds // 3600)


print("  {:<10} {:<9} {:>4} {:<22} {:<39}".format("Платформа", "Ключ", "DC", "Состояние", "IP"))
for key in keys:
    if key.get("connected"):
        state = "подключено ({})".format(key.get("connections", 0))
    else:
        state = ago(key.get("idle_seconds", 0))
    print("  {:<10} {:<9} {:>4} {:<22} {:<39}".format(
        str(key.get("platform", "Undefined")), str(key.get("id", "?")),
        str(key.get("dc", "?")), state, str(key.get("ip", ""))))
' || { err "Не удалось разобрать устройства $name"; return 1; }
}

cmd_audit() { # cmd_audit [ЧИСЛО] — последние события журнала аудита
    local limit=${1:-20} response
    [[ $limit =~ ^[0-9]{1,3}$ ]] && ((10#$limit >= 1 && 10#$limit <= 256)) || { err 'Использование: users audit [1–256]'; return 1; }
    response=$(api_try GET "/v1/events?limit=$((10#$limit))" 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    api_check "$response" 2>/dev/null || { err "Не удалось получить журнал:$(api_check "$response" 2>&1 || true)"; return 1; }
    printf '%s' "$response" | python3 -c '
import datetime
import json
import sys

events = (json.load(sys.stdin).get("data") or {}).get("events") or []
if not events:
    print("  Событий нет")
    sys.exit(0)


def when(v):
    if isinstance(v, (int, float)):
        v = v / 1000.0 if v > 1e11 else v
        return datetime.datetime.utcfromtimestamp(v).strftime("%Y-%m-%d %H:%M:%S")
    return str(v).replace("T", " ").rstrip("Zz")[:19]


print("  {:<19}  {:<18} {:<16} {}".format("Время (UTC)", "Действие", "Пользователь", "Поля"))
for e in events:
    fields = e.get("fields") or []
    if isinstance(fields, dict):
        text = ", ".join("{}={}".format(k, fields[k]) for k in sorted(fields))
    elif isinstance(fields, list):
        text = ", ".join(str(f) for f in fields)
    else:
        text = str(fields)
    print("  {:<19}  {:<18} {:<16} {}".format(
        when(e.get("at", "")), str(e.get("action", "?")), str(e.get("user") or "—"), text.replace("\n", " ")))
' || { err 'Не удалось разобрать журнал'; return 1; }
}

cmd_users() {
    local action=${1-list}
    case $action in
        list)
            cmd_users_list ;;
        add)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users add ИМЯ [--secret HEX] [--modes ee,dd,web]'; return 1; }
            cmd_users_add "${cargs[1]}" ;;
        enable)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users enable ИМЯ'; return 1; }
            cmd_users_set_enabled "${cargs[1]}" true 'включён' ;;
        disable)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users disable ИМЯ'; return 1; }
            cmd_users_set_enabled "${cargs[1]}" false 'отключён' ;;
        remove|delete)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users remove ИМЯ [--yes]'; return 1; }
            cmd_users_remove "${cargs[1]}" "${cargs[2]-}" ;;
        rotate)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users rotate ИМЯ'; return 1; }
            cmd_users_rotate "${cargs[1]}" ;;
        show)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users show ИМЯ'; return 1; }
            cmd_users_show "${cargs[1]}" ;;
        devices)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users devices ИМЯ'; return 1; }
            cmd_users_devices "${cargs[1]}" ;;
        set)
            ((${#cargs[@]} >= 4)) || { err 'Использование: install.sh users set ИМЯ expires_at|data_quota_bytes|max_unique_ips|max_devices|canary|rate_limit_up_bytes_per_sec|rate_limit_down_bytes_per_sec|media_rate_limit_up_bytes_per_sec|media_rate_limit_down_bytes_per_sec|note|ad_tag|modes ЗНАЧЕНИЕ'; return 1; }
            cmd_users_set "${cargs[1]}" "${cargs[2]}" "${cargs[3]}" ;;
        reset-quota)
            ((${#cargs[@]} >= 2)) || { err 'Использование: install.sh users reset-quota ИМЯ'; return 1; }
            cmd_users_action "${cargs[1]}" reset-quota ;;
        audit)
            cmd_audit "${cargs[1]-}" ;;
        *)
            err "Неизвестное действие users: $action (list|add|enable|disable|remove|rotate|show|devices|set|reset-quota|audit)"
            return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Медиа-шейпинг: живые правила через API (/v1/shaping), без перезапуска
# ---------------------------------------------------------------------------
shaping_body() { # shaping_body ПРАВИЛО ПОЛЕ ЗНАЧЕНИЕ — печатает JSON-тело PATCH или причину отказа (код 1)
    python3 - "${1-}" "${2-}" "${3-}" <<'PY'
import json
import re
import sys

rule, field, raw = sys.argv[1], sys.argv[2], sys.argv[3].strip()
MAX_RATE = 100_000_000
MIN_BURST, MAX_BURST = 16, 1024 * 1024


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


if rule not in ("media_download", "media_upload"):
    fail("Правило: media_download (загрузка медиа клиентом) или media_upload (отправка)")
if field in ("user_kbps", "total_kbps"):
    if not re.fullmatch(r"\d{1,9}", raw) or int(raw) > MAX_RATE:
        fail("{}: целое число кбит/с от 0 (без лимита) до {}".format(field, MAX_RATE))
    value = int(raw)
elif field == "burst_kib":
    if not re.fullmatch(r"\d{1,7}", raw) or not (int(raw) == 0 or MIN_BURST <= int(raw) <= MAX_BURST):
        fail("burst_kib: 0 (по умолчанию) или от {} до {} КиБ".format(MIN_BURST, MAX_BURST))
    value = int(raw)
elif field == "dcs":
    if raw.lower() in ("", "all", "none", "-", "все"):
        value = []
    else:
        value = []
        for part in raw.split(","):
            part = part.strip()
            if not re.fullmatch(r"-[1-5]", part):
                fail("dcs: медиа-DC через запятую (-1…-5), например -2,-4; all — все медиа-DC")
            if int(part) in value:
                fail("dcs: DC {} указан дважды".format(part))
            value.append(int(part))
else:
    fail("Поле: user_kbps, total_kbps, burst_kib или dcs")
print(json.dumps({rule: {field: value}}, ensure_ascii=True, separators=(",", ":")))
PY
}

shaping_render() { # shaping_render — читает ответ /v1/shaping из stdin, печатает строки «ПОДПИСЬ<TAB>ЗНАЧЕНИЕ»
    python3 -c '
import json
import sys

data = json.load(sys.stdin).get("data") or {}


def rate(kbps):
    kbps = int(kbps or 0)
    if kbps == 0:
        return "без лимита"
    return "{} кбит/с (≈{:.2f} МБ/с)".format(kbps, kbps * 125 / 1e6)


def speed(bps):
    value = float(bps or 0)
    for unit in ("Б/с", "КиБ/с", "МиБ/с", "ГиБ/с"):
        if value < 1024 or unit == "ГиБ/с":
            return "{:.0f} {}".format(value, unit) if unit == "Б/с" else "{:.1f} {}".format(value, unit)
        value /= 1024


def dcs(items):
    return ", ".join(str(dc) for dc in items) if items else "все медиа-DC"


source = data.get("source")
rows = [("Источник", "API (до перезапуска или reset)" if source == "api" else "файл конфигурации")]
names = (("media_download", "Медиа ↓ (Telegram → клиент)"), ("media_upload", "Медиа ↑ (клиент → Telegram)"))
effective = data.get("effective") or {}
configured = data.get("configured") or {}
state = data.get("state") or {}
for key, title in names:
    rule = effective.get(key) or {}
    live = state.get(key) or {}
    rows.append(("", ""))
    rows.append((title, ""))
    rows.append(("  На пользователя", rate(rule.get("user_kbps"))))
    rows.append(("  Всего на сервер", rate(rule.get("total_kbps"))))
    burst = int(rule.get("burst_kib") or 0)
    rows.append(("  Запас (burst)", "{} КиБ".format(burst) if burst else "по умолчанию"))
    rows.append(("  DC", dcs(rule.get("dcs") or [])))
    if source == "api" and configured.get(key) != rule:
        base = configured.get(key) or {}
        rows.append(("  В конфиге", "{} / всего {} / burst {} / DC {}".format(
            rate(base.get("user_kbps")), rate(base.get("total_kbps")),
            base.get("burst_kib", 0), dcs(base.get("dcs") or []))))
    rows.append(("  Активных", "{} (тяжёлых {})".format(live.get("active_users", 0), live.get("heavy_users", 0))))
    rows.append(("  Лёгкие используют", speed(live.get("light_bytes_per_sec", 0))))
for label, value in rows:
    print("{}\t{}".format(label, value))
'
}

cmd_shaping_show() {
    local response rows label value
    response=$(api_try GET /v1/shaping 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    api_check "$response" 2>/dev/null || { err "Не удалось получить правила шейпинга:$(api_check "$response" 2>&1 || true)"; return 1; }
    rows=$(printf '%s' "$response" | shaping_render) || { err 'Не удалось разобрать ответ'; return 1; }
    section 'Медиа-шейпинг'
    while IFS=$'\t' read -r label value; do
        if [[ -z $label ]]; then printf '\n'; else kv "$label" "$value"; fi
    done <<<"$rows"
}

cmd_shaping_set() { # cmd_shaping_set ПРАВИЛО ПОЛЕ ЗНАЧЕНИЕ — изменить одно поле живого правила
    local body response msg
    body=$(shaping_body "${1-}" "${2-}" "${3-}" 2>&1) || { err "$body"; return 1; }
    response=$(api_try PATCH /v1/shaping "$body" 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    msg=$(api_check "$response" 2>&1) || { err "Не удалось изменить шейпинг:${msg}"; return 1; }
    ok "Шейпинг $1.$2 обновлён · действует до перезапуска или shaping reset"
}

cmd_shaping_reset() {
    local response msg
    response=$(api_try DELETE /v1/shaping 2>&1) \
        || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
    msg=$(api_check "$response" 2>&1) || { err "Не удалось сбросить шейпинг:${msg}"; return 1; }
    ok 'Шейпинг возвращён к правилам из файла конфигурации'
}

cmd_shaping() { # cmd_shaping [show|set ПРАВИЛО ПОЛЕ ЗНАЧЕНИЕ|reset]
    local action=${1-show}
    case $action in
        show) cmd_shaping_show ;;
        set)
            (($# >= 4)) || { err 'Использование: install.sh shaping set media_download|media_upload user_kbps|total_kbps|burst_kib|dcs ЗНАЧЕНИЕ'; return 1; }
            cmd_shaping_set "$2" "$3" "$4" ;;
        reset) cmd_shaping_reset ;;
        *)
            err "Неизвестное действие shaping: $action (show|set|reset)"
            return 1 ;;
    esac
}

cmd_suspects() { # cmd_suspects [list [МИН]|json|block [МИН_SCORE]|unblock]
    local action=${1:-list} arg=${2-} response
    case $action in
        ''|list|[0-9]*)
            [[ $action =~ ^[0-9]+$ ]] && arg=$action
            [[ -z $arg || $arg =~ ^[0-9]$ ]] || { err 'Использование: suspects [МИН_СОВПАДЕНИЙ 0–9]'; return 1; }
            response=$(api_try GET "/v1/suspects?limit=200&min_matches=${arg:-0}" 2>&1) \
                || { err "Нет связи с API: ${response:-ошибка curl}"; return 1; }
            api_check "$response" 2>/dev/null || { err "Не удалось получить список:$(api_check "$response" 2>&1 || true)"; return 1; }
            section 'Подозрительные адреса'
            printf '%s' "$response" | python3 -c '
import datetime, json, sys
data = json.load(sys.stdin).get("data") or {}
rows = data.get("suspects") or []
codes = {"probe_session": "A", "secret_text": "B", "raw_obfuscated2": "C", "multi_mode": "D",
         "wrong_secret": "E", "port_check": "F", "repeat_visits": "G", "junk": "H", "canary": "K"}
by = data.get("by_matches") or {}
print()
print("  Всего: {} · по числу совпадений: {} · под наблюдением: {} · теневой бан: {}".format(
    data.get("total", 0),
    ", ".join("{}×{}".format(k, by[k]) for k in sorted(by, key=int, reverse=True)) or "—",
    data.get("watched", 0), data.get("shadow_banned", 0)))
if not rows:
    print("  Подозрительных адресов нет. Учёт выключен по умолчанию: \"suspects\": true")
    print("  в /etc/mtdd/config.json включает его (\"fingerprint\": true — ещё и платформу по SYN и TLS).")
    sys.exit(0)


def ago(text):
    try:
        then = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except Exception:
        return text
    seconds = int((datetime.datetime.now(datetime.timezone.utc) - then).total_seconds())
    if seconds < 60:
        return "{} с".format(seconds)
    if seconds < 3600:
        return "{} мин".format(seconds // 60)
    if seconds < 86400:
        return "{} ч".format(seconds // 3600)
    return "{} д".format(seconds // 86400)


# ОС по отпечатку SYN: видна и у тех, кто не похож на клиента Telegram
# (платформа у них Undefined — её определяют TLS и SYN вместе).
syn_os = {"linux": "Linux", "windows": "Windows", "apple": "Apple"}
print("  {:>3} {:>5}  {:<39} {:<16} {:>5} {:>7}  {:<9} {:<8} {}".format(
    "Сов", "Score", "IP", "Признаки", "Хиты", "Был", "Платф.", "ОС(SYN)", "Пользователь"))
for row in rows:
    signals = row.get("signals") or {}
    marks = "".join(codes.get(name, "?") + ("" if count == 1 else str(min(count, 99)))
                    for name, count in sorted(signals.items(), key=lambda kv: codes.get(kv[0], "Z")))
    flags = ((" !бан" if row.get("shadow_banned") else "") + (" ·лог" if row.get("watched") else "")
             + (" ·клиент" if row.get("real_client") else ""))
    syn = row.get("syn") or {}
    print("  {:>3} {:>5}  {:<39} {:<16} {:>5} {:>7}  {:<9} {:<8} {}{}".format(
        row.get("matches", 0), round(row.get("score", 0)), row.get("ip", "?"), marks[:16],
        row.get("hits", 0), ago(row.get("last_seen", "")), row.get("platform", ""),
        syn_os.get(syn.get("layout", ""), "—"), row.get("user") or "—", flags))
print()
print("  A сессия-зонд (req_pq и уход) · B секрет текстом · C obfuscated2 без FakeTLS")
print("  D FakeTLS + obfuscated2 разом · E наш домен, неверный секрет · F connect без данных")
print("  G повторные короткие визиты · H мусор/чужой SNI/replay · K ловушка (canary)")
print("  Цифра после буквы — число повторов · ·клиент — с адреса были и настоящие сессии (A/E/F/G/H не считаются)")
print("  Платф. — клиент Telegram (TLS и SYN вместе); Undefined — рукопожатие не как у Telegram · ОС(SYN) — система по TCP-стеку")
' || { err 'Не удалось разобрать список'; return 1; } ;;
        json)
            api GET "/v1/suspects?limit=100000" ;;
        block)
            arg=${arg:-60}
            [[ $arg =~ ^[0-9]+$ ]] && ((10#$arg >= 1 && 10#$arg <= 100)) || { err 'Использование: suspects block [МИН_SCORE 1–100]'; return 1; }
            need nft
            response=$(api GET "/v1/suspects?format=ips&limit=100000&min_score=$((10#$arg))") || { err 'Не удалось получить адреса'; return 1; }
            local v4=() v6=() ip
            while IFS= read -r ip; do
                [[ -z $ip ]] && continue
                if [[ $ip == *:* ]]; then v6+=("$ip"); else v4+=("$ip"); fi
            done <<<"$response"
            {
                printf 'table inet mtdd_suspects
delete table inet mtdd_suspects
'
                printf 'table inet mtdd_suspects {
'
                printf '  set v4 { type ipv4_addr; %s}
' "$( ((${#v4[@]})) && printf 'elements = { %s }; ' "$(IFS=,; echo "${v4[*]}")")"
                printf '  set v6 { type ipv6_addr; %s}
' "$( ((${#v6[@]})) && printf 'elements = { %s }; ' "$(IFS=,; echo "${v6[*]}")")"
                printf '  chain input { type filter hook input priority -5; policy accept;
'
                printf '    ip saddr @v4 drop
    ip6 saddr @v6 drop
  }
}
'
            } | nft -f - || { err 'nft не применил правила'; return 1; }
            ok "Заблокировано адресов: $(( ${#v4[@]} + ${#v6[@]} )) (score ≥ $((10#$arg))). Снять: mtdd-ctl suspects unblock"
            warn 'Блокировка до перезагрузки; мгновенный отказ сам по себе заметен — мягче suspect_ban_score в конфиге' ;;
        unblock)
            need nft
            nft delete table inet mtdd_suspects 2>/dev/null && ok 'Блокировка снята' || warn 'Блокировки не было' ;;
        *)
            err 'Использование: suspects [МИН_СОВПАДЕНИЙ] | json | block [МИН_SCORE] | unblock'
            return 1 ;;
    esac
}

cmd_links() {
    if ((${#cargs[@]} >= 1)); then
        print_user_link "${cargs[0]}"
        return
    fi
    local names rc=0 name
    names=$(api GET /v1/users 2>/dev/null | python3 -c 'import json, sys; d = json.load(sys.stdin)["data"]["users"]; print("\n".join(u["name"] for u in d))') \
        || { err 'Не удалось получить список пользователей'; return 1; }
    [[ -n $names ]] || { warn 'Пользователей нет'; return 0; }
    while IFS= read -r name; do
        print_user_link "$name" || rc=1
    done <<< "$names"
    return "$rc"
}

# WEB-прокси: настройки шлюза (/v1/config) и живые счётчики (/v1/web).
cmd_web() {
    local web config
    section 'mtdd · WEB-прокси'
    web=$(api GET /v1/web 2>/dev/null) || { err 'API не отвечает'; return 1; }
    config=$(api GET /v1/config 2>/dev/null) || config='{}'
    WEB_JSON=$web CONFIG_JSON=$config python3 - <<'PY' || { err 'Не удалось разобрать /v1/web'; return 1; }
import json, os
web = json.loads(os.environ["WEB_JSON"]).get("data", {})
config = json.loads(os.environ["CONFIG_JSON"]).get("data", {}).get("config", {})
settings = config.get("web", {}) if isinstance(config, dict) else {}
if not web.get("enabled"):
    print("  WEB-прокси выключен. Включить: sudo mtdd-ctl modes ee,web --web-domain ВАШ-ДОМЕН")
    print("  (нужна A-запись домена на этот сервер, порты 80 и 443)")
    raise SystemExit(0)
def row(key, value):
    print("  {:<22} {}".format(key, value))
hosts = ", ".join(web.get("hosts", [])) or "—"
base = web.get("base_path") or ""
row("Хосты", hosts + (" · путь /" + base + "/" if base else ""))
row("Транспорт", {"websocket": "WebSocket (запасной — HTTPS)", "https": "HTTPS"}.get(web.get("carrier"), web.get("carrier", "?")))
rtc_listen = settings.get("rtc_listen") if isinstance(settings, dict) else None
if rtc_listen:
    ports = [str(a).rsplit(":", 1)[-1] for a in (rtc_listen if isinstance(rtc_listen, list) else [rtc_listen])]
    row("WebRTC", "включён · UDP {} · адрес {} · возврат через {} с".format(
        ", ".join(ports), settings.get("rtc_public_ip", "?"), settings.get("rtc_return_seconds", 15)))
own_tls = bool(settings.get("tls_cert_path"))
row("TLS", "свой, сессии в ядре (kTLS)" if own_tls else "фронт за маскировкой (Caddy)")
row("Сайт-приманка", settings.get("decoy", "?"))
tls_domain = config.get("tls_domain", "")
if tls_domain and tls_domain.lower() in [h.lower() for h in web.get("hosts", [])]:
    row("FakeTLS", "на том же домене — различим при активной проверке (дайте ee другой tls_domain)")
elif tls_domain:
    row("FakeTLS", "отдельный домен " + tls_domain)
stats = web.get("stats", {})
live = stats.get("sessions_live", 0)
ws = stats.get("sessions_websocket", 0)
rtc = stats.get("sessions_webrtc", 0)
print()
row("Сессий", "{} (WebSocket {}, WebRTC {}, HTTPS {}) · всего создано {}".format(
    live, ws, rtc, max(live - ws - rtc, 0), stats.get("sessions_created", 0)))
bridges = stats.get("rtc_bridges", {})
if bridges:
    ends = stats.get("rtc_ends", {})
    by_kind = stats.get("rtc_bridges_live", {})
    on = stats.get("rtc_channels_live", {})
    capable = sum(v for k, v in by_kind.items() if k.startswith("available"))
    row("WebRTC сейчас", "{} из {} сессий ({:.0%}) · потолок {} ({:.0%}): у остальных нет API".format(
        rtc, live, rtc / live if live else 0, capable, capable / live if live else 0)
        if live else "нет живых сессий")
    for kind, title in (("available.app", "  Android"), ("absent.app", "  iOS, Desktop WebView"),
                        ("available.loopback", "  Desktop, iframe"), ("absent.loopback", "  браузер без API")):
        if bridges.get(kind) or by_kind.get(kind):
            row(title, "живых {} · на канале {} · всего мостов {}".format(by_kind.get(kind, 0), on.get(kind, 0), bridges.get(kind, 0)))
    available = sum(v for k, v in bridges.items() if k.startswith("available"))
    row("WebRTC всего", "API есть у {} из {} мостов · offer {} · каналов {} (повторных {}) · на WebSocket {} · смен пути {}".format(
        available, sum(bridges.values()), stats.get("rtc_offers", 0),
        stats.get("rtc_established", 0), stats.get("rtc_returns", 0),
        stats.get("rtc_fallbacks", 0), stats.get("rtc_path_moves", 0)))
    failures = {k: v for k, v in stats.get("rtc_setup_failures", {}).items() if v}
    if failures:
        row("WebRTC: не встали", ", ".join("{} {}".format(k, v) for k, v in sorted(failures.items(), key=lambda x: -x[1])))
    ended = {k: v for k, v in ends.items() if v}
    if ended:
        row("WebRTC: завершения", ", ".join("{} {}".format(k, v) for k, v in sorted(ended.items(), key=lambda x: -x[1])))
    left = {k: v for k, v in stats.get("rtc_bridge_ends", {}).items() if v}
    if left:
        row("WebRTC: ушёл мост", ", ".join("{} {}".format(k.replace(".", "/"), v)
                                           for k, v in sorted(left.items(), key=lambda x: -x[1])[:6]))
row("Потоков", "{} · отказов {}".format(stats.get("streams_live", 0), stats.get("stream_refused", 0)))
row("Страниц моста", stats.get("bridge_pages", 0))
row("Запросов к сайту", stats.get("decoy_requests", 0))
row("Локальных 404", "{} (подлинная метка не по назначению)".format(stats.get("local_404", 0)))
print()
print("  Ссылки tg://webproxy — sudo mtdd-ctl links")
PY
}

# cmd_modes [СПИСОК] — показать режимы сервера или сменить их (ee, dd, web).
# Для web нужен свой домен (--web-domain или из конфигурации): Caddy выпускает
# сертификат, mtdd перезапускается. Ошибка WEB-настройки завершает команду.
cmd_modes() {
    local current candidate
    current=$(config_modes) || { err 'Не удалось прочитать конфигурацию'; return 1; }
    if ((${#cargs[@]} == 0)); then
        section 'mtdd · режимы'
        kv 'Включены' "${current//,/, }"
        if has_mode "$current" ee; then
            if [[ -n $(cfg_get own_tls '') ]]; then
                kv 'ee' "FakeTLS, свой сайт $(cfg_get tls_domain '?') (selfsteal)"
            else
                kv 'ee' "FakeTLS под $(cfg_get tls_domain '?')"
            fi
        else
            kv 'ee' 'выключен'
        fi
        has_mode "$current" dd && kv 'dd' 'обфускация без TLS (заметна для DPI)' || kv 'dd' 'выключен'
        if has_mode "$current" web; then
            kv 'web' "WEB-прокси: $(python3 -c 'import json,sys; print(", ".join((json.load(open(sys.argv[1])).get("web") or {}).get("hosts") or []))' "$MTDD_CONF")"
        else
            kv 'web' 'выключен'
        fi
        printf '\n'
        step 'Сменить: sudo mtdd-ctl modes ee,dd,web [--domain FAKETLS-ДОМЕН [--selfsteal]] [--web-domain WEB-ДОМЕН]'
        step 'Режимы пользователя: sudo mtdd-ctl users set ИМЯ modes ee,web (none — все режимы сервера)'
        return 0
    fi
    modes=$(normalize_modes "${cargs[0]}") || { err 'Режимы: список из ee, dd, web через запятую'; return 1; }
    if [[ $modes == "$current" && -z $web_domain && -z $domain ]] && ((!selfsteal)); then
        ok "Режимы не изменились: ${modes//,/, }"
        return 0
    fi
    public_host=$(cfg_get public_host '')
    public_port=$(cfg_get public_port '')
    mode_inputs_from_config
    mode_sites_setup
    candidate=$(mktemp /etc/mtdd/.config.XXXXXXXX)
    write_mode_config "$MTDD_CONF" "$candidate"
    chown root:mtdd "$candidate"
    chmod 0640 "$candidate"
    if ! "$MTDD_BIN" --config "$candidate" --check-config >/dev/null; then
        rm -f -- "$candidate"
        err 'Проверка конфигурации не пройдена; режимы не изменены'
        return 1
    fi
    mv -f -- "$candidate" "$MTDD_CONF"
    if [[ $selfsteal_state == 0 ]]; then own_cert_sync_remove; fi
    ok "Режимы: ${modes//,/, }"
    systemctl restart "$MTDD_SERVICE" || { err 'Не удалось перезапустить службу'; return 1; }
    ok 'Служба перезапущена; ссылки:'
    sleep 1
    cargs=()
    cmd_links
}

# Меню: смена режимов в подоболочке — die в настройке WEB не закрывает меню.
menu_modes() {
    local list web
    menu_run cmd_modes
    menu_read list '  › Новые режимы (ee,dd,web; Enter — оставить): ' || return 0
    [[ -n $list ]] || return 0
    if has_mode "$(normalize_modes "$list" 2>/dev/null || true)" web &&
        [[ -z $(python3 -c 'import json,sys; print(((json.load(open(sys.argv[1])).get("web") or {}).get("hosts") or [""])[0])' "$MTDD_CONF") ]]; then
        menu_read web '  › Домен WEB-прокси (A-запись на этот сервер): ' || return 0
        web_domain=$web
    fi
    cargs=("$list")
    menu_run in_subshell cmd_modes
    cargs=()
    menu_pause
}

in_subshell() { ( "$@" ); }

cmd_rotate() {
    ((${#cargs[@]} >= 1)) || { err 'Использование: install.sh rotate ИМЯ'; return 1; }
    cmd_users_rotate "${cargs[0]}"
}

# ---------------------------------------------------------------------------
# Метрики: дашборд, история измерений и графики
# ---------------------------------------------------------------------------
metrics_python() {
    cat <<'PY'
import json
import os
import re
import shutil
import sys
import textwrap
import time
import unicodedata

# Цвета приходят из bash; без MTDD_COLOR=1 (NO_COLOR, не TTY) они пустые,
# и статус передаётся только символами и текстом.
COLOR = os.environ.get("MTDD_COLOR") == "1"


def c(name):
    return os.environ.get("MTDD_C_" + name, "") if COLOR else ""


RESET = c("RESET")
BOLD = c("BOLD")
DIM = c("DIM")
GRAY = c("GRAY")
ACCENT = c("ACCENT")
VIOLET = c("VIOLET")
GREEN = c("GREEN")
YELLOW = c("YELLOW")
RED = c("RED")

# 8 уровней в одной строке; 3 строки дают 24
BLOCKS = "\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588"
GRAPH_ROWS = 3
LEVELS = GRAPH_ROWS * len(BLOCKS)
# минимальная ширина карточки KPI
CARD_MIN = 28
HISTORY_POINTS = 120
ANSI = re.compile(r"\033\[[0-9;]*m")

# Статус: (символ, цвет). Символ есть всегда — цвет его только усиливает.
STATUS = {
    "ok": ("\u2713", GREEN),
    "warn": ("!", YELLOW),
    "bad": ("\u2717", RED),
    "na": ("\u00b7", GRAY),
}


def term_width():
    # Ширина области вывода: на колонку уже терминала, чтобы не переносилось.
    cols = shutil.get_terminal_size((80, 24)).columns
    return max(38, min(119, cols - 1))


WIDTH = term_width()
# ширина содержимого после отступа в 2 пробела
AVAIL = WIDTH - 2


# --- Текст и ширина -------------------------------------------------------

def char_width(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def width(text):
    return sum(char_width(ch) for ch in ANSI.sub("", text))


def pad(text, size):
    return text + " " * max(0, size - width(text))


def rpad(text, size):
    return " " * max(0, size - width(text)) + text


def clip(text, size):
    # Обрезает по отображаемой ширине, не ломая ANSI-последовательности.
    if width(text) <= size:
        return text
    out, used = [], 0
    for part in re.split(r"(\033\[[0-9;]*m)", text):
        if ANSI.fullmatch(part):
            out.append(part)
            continue
        for ch in part:
            if used + char_width(ch) > size - 1:
                return "".join(out) + "\u2026" + RESET
            out.append(ch)
            used += char_width(ch)
    return "".join(out)


def cell(text, size, color=""):
    body = pad(clip(text, size), size)
    return (color + body + RESET) if color else body


def spread(left, right, size):
    # left у левого края, right у правого, в одну строку шириной size.
    right_w = width(right)
    left = clip(left, max(1, size - right_w - 1))
    return left + " " * max(1, size - width(left) - right_w) + right


def plural(count, one, few, many):
    count = int(count)
    if count % 10 == 1 and count % 100 != 11:
        return one
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return few
    return many


def num(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return "\u2014"
    return "{:,}".format(value).replace(",", "\u2009")


def human(size):
    try:
        size = float(size or 0)
    except (TypeError, ValueError):
        return "\u2014"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            if unit == "B" or size >= 100:
                return "{:.0f} {}".format(size, unit)
            return "{:.1f} {}".format(size, unit)
        size /= 1024.0
    return "{:.0f} B".format(size)


def human_rate(value):
    return human(value) + "/\u0441"


def ms(value):
    return "{:.0f} ms".format(value)


def human_duration(seconds):
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "\u2014"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return "{} \u0434 {} \u0447".format(days, hours)
    if hours:
        return "{} \u0447 {} \u043c".format(hours, minutes)
    if minutes:
        return "{} \u043c\u0438\u043d".format(minutes)
    return "{} \u0441".format(secs)


# --- Оформление: статусы, секции, заметки ----------------------------------

def badge(status):
    symbol, color = STATUS[status]
    return color + BOLD + symbol + RESET


def status_text(status, text):
    return badge(status) + " " + STATUS[status][1] + text + RESET


def rtt_status(value):
    if value is None:
        return "na"
    return "ok" if value < 80 else ("warn" if value < 150 else "bad")


def rtt_color(value):
    return STATUS[rtt_status(value)][1]


def section(title):
    return (
        "\n  " + VIOLET + "\u258c" + RESET + " " + BOLD + clip(title, AVAIL - 2) + RESET
        + "\n  " + GRAY + "\u2500" * AVAIL + RESET
    )


def note(text):
    return "  " + DIM + clip(text, AVAIL) + RESET


def wrap_note(text):
    # Длинную заметку переносит по словам на несколько строк.
    return [note(line) for line in textwrap.wrap(text, AVAIL)]


def wrap_items(items):
    # Элементы через « · » с переносом по ширине (для сводок в одну-две строки).
    lines, current = [], ""
    for item in items:
        candidate = (current + " \u00b7 " + item) if current else item
        if current and width(candidate) > AVAIL:
            lines.append(current)
            current = item
        else:
            current = candidate
    if current:
        lines.append(current)
    return [note(line) for line in lines]


def pairs(items):
    # Пары «подпись — значение»: две колонки на широком экране, одна на узком.
    cols = 3 if AVAIL >= 100 else (2 if AVAIL >= 60 else 1)
    col_w = AVAIL // cols
    label_w = 18
    out = []
    for start in range(0, len(items), cols):
        line = "  "
        for label, value in items[start:start + cols]:
            line += GRAY + pad(clip(label, label_w), label_w) + RESET
            line += cell(str(value), col_w - label_w)
        out.append(line.rstrip())
    return out


# --- Разбор данных -----------------------------------------------------------

def load_prom(path):
    series = {}
    if not path:
        return series
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or " " not in line:
                    continue
                key, rest = line.split(" ", 1)
                labels = {}
                if "{" in key:
                    key, raw = key.split("{", 1)
                    for item in raw.rstrip("}").split(","):
                        if "=" not in item:
                            continue
                        label, value = item.split("=", 1)
                        labels[label.strip()] = value.strip().strip('"')
                try:
                    value = float(rest)
                except ValueError:
                    continue
                series.setdefault(key, []).append((labels, value))
    except OSError:
        return {}
    return series


def prom_scalar(prom, key):
    items = prom.get(key) or []
    if not items:
        return None
    return int(items[0][1])


def pnum(prom, key):
    value = prom_scalar(prom, key)
    return num(value) if value is not None else "\u2014"


def history_path():
    return os.environ.get("MTDD_HISTORY_FILE", "")


def history_load(path):
    # TSV из 8 колонок; строки другого вида (старые/битые) пропускаются.
    rows = []
    if not path:
        return rows
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) != 8:
                    continue
                try:
                    rows.append([float(part) for part in parts])
                except ValueError:
                    continue
    except OSError:
        return []
    return rows


def history_save(path, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(
                "{:.0f}\t{:.0f}\t{:.0f}\t{:.0f}\t{:.1f}\t{:.0f}\t{:.0f}\t{:.0f}\n".format(*row)
            )
    os.replace(tmp, path)


def sample(data, force=False):
    path = history_path()
    if not path:
        return
    now = time.time()
    rows = history_load(path)
    try:
        interval = float(os.environ.get("MTDD_METRICS_INTERVAL", "25"))
    except ValueError:
        interval = 25.0
    if not force and rows and now - rows[-1][0] < interval:
        return
    me = data.get("me") or {}
    traffic = 0.0
    rtts = []
    for dc in me.get("dcs") or []:
        traffic += float(dc.get("rx_bytes_total", 0)) + float(dc.get("tx_bytes_total", 0))
        if dc.get("connected") and dc.get("ping_rtt_us"):
            rtts.append(float(dc["ping_rtt_us"]) / 1000.0)
    rows.append(
        [
            now,
            float(data.get("connections_active", 0)),
            float(data.get("unique_ips_active", 0)),
            traffic,
            (sum(rtts) / len(rtts)) if rtts else 0.0,
            float(me.get("connected_dcs", 0)),
            float(data.get("connections_rejected_total", 0)),
            float(data.get("connections_accepted_total", 0)),
        ]
    )
    rows = rows[-5000:]
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        history_save(path, rows)
    except OSError:
        pass


def rate_series(points):
    rates = []
    for prev, cur in zip(points, points[1:]):
        delta_t = cur[0] - prev[0]
        if delta_t <= 0:
            continue
        rates.append(max(0.0, (cur[3] - prev[3]) / delta_t))
    return rates


def estimate(node):
    # Оценка из {"estimate": N} или голого числа; None, если поля нет.
    if isinstance(node, dict):
        node = node.get("estimate")
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return int(node)
    return None


def period_active(history, key):
    # «Активные» IP за период: имена полей у разных версий сервера могут отличаться.
    own = history.get(key)
    candidates = [history.get(key + "_active")]
    if isinstance(own, dict):
        candidates += [own.get("active"), own.get("active_estimate")]
    for node in candidates:
        value = estimate(node)
        if value is not None:
            return value
    return None


def ip_rows(data, history):
    # [(подпись, замеченные, активные)] — активные None у старых серверов.
    now_active = estimate(data.get("unique_ips_active"))
    now_seen = estimate(data.get("unique_ips_seen"))
    has_active = now_seen is not None or any(
        period_active(history, key) is not None for key in ("hour", "day", "week")
    )
    if has_active:
        rows = [("\u0441\u0435\u0439\u0447\u0430\u0441", now_seen, now_active)]
    else:
        rows = [("\u0441\u0435\u0439\u0447\u0430\u0441", now_active, None)]
    for key, label in (("hour", "\u0447\u0430\u0441"), ("day", "\u0434\u0435\u043d\u044c"), ("week", "\u043d\u0435\u0434\u0435\u043b\u044f")):
        rows.append((label, estimate(history.get(key)), period_active(history, key)))
    return rows, has_active


def fmt_ip(value, approx):
    if value is None:
        return "\u2014"
    return ("\u2248" if approx else "") + num(value)


# --- Карточки KPI ------------------------------------------------------------

def card(title, big, lines, size, body_height):
    # Рамка ╭─ Заголовок ─╮ с body_height строками внутри.
    inner = size - 4
    title = clip(title, size - 6)
    top = (
        GRAY + "\u256d\u2500" + RESET + " " + BOLD + title + RESET + " "
        + GRAY + "\u2500" * (size - width(title) - 5) + "\u256e" + RESET
    )
    body = [big] + lines
    body += [""] * (body_height - len(body))
    out = [top]
    for text in body:
        out.append(
            GRAY + "\u2502" + RESET + " " + pad(clip(text, inner), inner) + " " + GRAY + "\u2502" + RESET
        )
    out.append(GRAY + "\u2570" + "\u2500" * (size - 2) + "\u256f" + RESET)
    return out


def card_columns():
    # Сколько карточек в ряд: 4 на широком терминале, 2 на среднем, 1 на узком.
    if AVAIL >= 4 * CARD_MIN + 3:
        return 4
    if AVAIL >= 2 * CARD_MIN + 1:
        return 2
    return 1


def render_cards(cards):
    per_row = card_columns()
    size = (AVAIL - (per_row - 1)) // per_row
    out = []
    for start in range(0, len(cards), per_row):
        group = cards[start:start + per_row]
        height = max(1 + len(item[2]) for item in group)
        boxes = [card(t, big, lines, size, height) for t, big, lines in group]
        for parts in zip(*boxes):
            out.append("  " + " ".join(parts))
    return out


def with_status(status, value, unit=""):
    text = BOLD + value + RESET
    if unit:
        text += " " + DIM + unit + RESET
    if status:
        text = badge(status) + " " + text
    return text


def connections_card(data):
    accepted = int(data.get("connections_accepted_total") or 0)
    rejected = int(data.get("connections_rejected_total") or 0)
    # Много отказов относительно принятых — повод заглянуть в причины.
    share = rejected / float(accepted + rejected) if accepted + rejected else 0.0
    status = "warn" if accepted + rejected >= 20 and share > 0.2 else "ok"
    return (
        "\u0421\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u044f",
        with_status(status, num(data.get("connections_active")), "\u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0445"),
        [
            GRAY + "\u043f\u0440\u0438\u043d\u044f\u0442\u043e " + RESET + num(accepted),
            GRAY + "\u043e\u0442\u043a\u043b\u043e\u043d\u0435\u043d\u043e " + RESET + num(rejected),
            GRAY + "\u0440\u0443\u043a\u043e\u043f\u043e\u0436\u0430\u0442\u0438\u0439 " + RESET + num(data.get("handshakes_total")),
        ],
    )


def ips_card(data, history):
    rows, has_active = ip_rows(data, history)
    now = rows[0]
    if has_active:
        head = BOLD + fmt_ip(now[2], False) + RESET + " / " + fmt_ip(now[1], False)
        head += " " + DIM + "\u0430\u043a\u0442. / \u0432\u0438\u0434." + RESET
    else:
        head = BOLD + fmt_ip(now[1], False) + RESET + " " + DIM + "\u0441\u0435\u0439\u0447\u0430\u0441" + RESET
    lines = []
    for label, seen, active in rows[1:]:
        if has_active:
            value = fmt_ip(active, True) + " / " + fmt_ip(seen, True)
        else:
            value = fmt_ip(seen, True)
        lines.append(GRAY + pad(label, 7) + RESET + value)
    return "\u0423\u043d\u0438\u043a\u0430\u043b\u044c\u043d\u044b\u0435 IP", head, lines


def traffic_card(dcs, rates):
    rx = sum(float(dc.get("rx_bytes_total", 0)) for dc in dcs)
    tx = sum(float(dc.get("tx_bytes_total", 0)) for dc in dcs)
    if rates:
        head = with_status(None, human_rate(rates[-1]))
        peak = GRAY + "\u043f\u0438\u043a " + RESET + human_rate(max(rates))
    else:
        head = DIM + "\u0441\u043e\u0431\u0438\u0440\u0430\u044e \u0438\u0441\u0442\u043e\u0440\u0438\u044e\u2026" + RESET
        peak = GRAY + "\u043f\u0438\u043a " + RESET + "\u2014"
    return (
        "\u0422\u0440\u0430\u0444\u0438\u043a \u0432 \u0441\u0435\u043a\u0443\u043d\u0434\u0443",
        head,
        [GRAY + "\u2193 \u043f\u0440\u0438\u043d\u044f\u0442\u043e " + RESET + human(rx), GRAY + "\u2191 \u043e\u0442\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u043e " + RESET + human(tx), peak],
    )


def rtt_card(dcs):
    live = [float(dc["ping_rtt_us"]) / 1000.0 for dc in dcs if dc.get("connected") and dc.get("ping_rtt_us")]
    up = sum(1 for dc in dcs if dc.get("connected"))
    if live:
        avg = sum(live) / len(live)
        head = with_status(rtt_status(avg), ms(avg))
        spread_text = "{:.0f}\u2013{:.0f} ms".format(min(live), max(live))
    else:
        head = with_status("na", "\u2014")
        spread_text = "\u2014"
    return (
        "ME RTT",
        head,
        [GRAY + "\u043f\u043e DC " + RESET + spread_text, GRAY + "DC \u0432 \u0441\u0435\u0442\u0438 " + RESET + "{} \u0438\u0437 {}".format(up, len(dcs))],
    )


# --- Графики ------------------------------------------------------------------

def resample(values, size):
    # Подгоняет ряд под size колонок: растягивает или усредняет по корзинам.
    count = len(values)
    if count == size:
        return list(values)
    if count < size:
        return [values[min(count - 1, int(i * count / size))] for i in range(size)]
    out = []
    for i in range(size):
        first = int(i * count / size)
        last = max(first + 1, int((i + 1) * count / size))
        chunk = values[first:last]
        out.append(sum(chunk) / len(chunk))
    return out


def level_of(value, low, high):
    # Уровень 1..24: минимум 1, чтобы нулевая линия всегда была видна.
    if high <= low:
        return LEVELS // 2 if low > 0 else 1
    ratio = (value - low) / (high - low)
    return 1 + max(0, min(LEVELS - 1, int(ratio * (LEVELS - 0.001))))


def block_for(level, row):
    # Символ ячейки: row=0 — нижняя строка графика, 2 — верхняя.
    fill = max(0, min(len(BLOCKS), level - row * len(BLOCKS)))
    return BLOCKS[fill - 1] if fill else " "


def paint_columns(levels, colors, row):
    out, current = [], None
    for level, color in zip(levels, colors):
        if color != current:
            out.append(RESET + color if current is not None else color)
            current = color
        out.append(block_for(level, row))
    return "".join(out) + (RESET if current else "")


def bounds(values, ranged=False):
    # Границы оси: от нуля, если разброс большой, иначе от минимума ряда.
    #
    # ranged=True — всегда от минимума (RTT: ноль на оси ничего не говорит).
    high = max(values)
    low = min(values) if ranged or min(values) >= 0.5 * high else 0.0
    return low, high


def graph(title, values, fmt, axis, color_of=None, status_of=None, ranged=False):
    # Трёхстрочный график: заголовок и текущее значение, ось min/max слева.
    if len(values) < 2:
        return [
            "  " + BOLD + title + RESET,
            "  " + DIM + "\u0441\u043e\u0431\u0438\u0440\u0430\u044e \u0438\u0441\u0442\u043e\u0440\u0438\u044e\u2026" + RESET,
            "",
        ]
    low, high = bounds(values, ranged)
    columns = AVAIL - axis - 2
    series = resample(values, columns)
    levels = [level_of(v, low, high) for v in series]
    colors = [color_of(v) if color_of else ACCENT for v in series]

    current = fmt(values[-1])
    if status_of:
        current = badge(status_of(values[-1])) + " " + current
    head = spread(
        "  " + BOLD + title + RESET,
        GRAY + "\u0441\u0435\u0439\u0447\u0430\u0441 " + RESET + BOLD + current + RESET,
        AVAIL + 2,
    )
    labels = {2: fmt(high), 1: "", 0: fmt(low)}
    out = [head]
    for row in (2, 1, 0):
        mark = "\u2502" if row == 1 else "\u2524"
        out.append(
            "  " + GRAY + rpad(labels[row], axis) + " " + mark + RESET
            + paint_columns(levels, colors, row)
        )
    out.append("")
    return out


def axis_width(specs):
    # Общая ширина подписей оси, чтобы все графики начинались с одной колонки.
    size = 0
    for _, values, fmt, extra in specs:
        if len(values) >= 2:
            low, high = bounds(values, extra.get("ranged", False))
            size = max(size, width(fmt(low)), width(fmt(high)))
    return size


def dynamics(rows, live):
    # Секция графиков по истории измерений.
    if len(rows) < 2:
        return [section("\u0414\u0438\u043d\u0430\u043c\u0438\u043a\u0430")] + [
            note("\u0441\u043e\u0431\u0438\u0440\u0430\u044e \u0438\u0441\u0442\u043e\u0440\u0438\u044e\u2026 \u0442\u043e\u0447\u043a\u0430 \u0434\u043e\u0431\u0430\u0432\u043b\u044f\u0435\u0442\u0441\u044f \u043f\u0440\u0438 status/metrics (\u043d\u0435 \u0447\u0430\u0449\u0435 \u0440\u0430\u0437\u0430 \u0432 25 \u0441)"),
            note("\u0436\u0438\u0432\u043e\u0439 \u0440\u0435\u0436\u0438\u043c \u0441 \u0433\u0440\u0430\u0444\u0438\u043a\u0430\u043c\u0438: sudo mtdd-ctl metrics --watch"),
        ]
    points = rows[-HISTORY_POINTS:]
    span = points[-1][0] - points[0][0]
    out = [section("\u0414\u0438\u043d\u0430\u043c\u0438\u043a\u0430 \u00b7 {} {} \u0437\u0430 {}".format(
        num(len(points)), plural(len(points), "\u0442\u043e\u0447\u043a\u0430", "\u0442\u043e\u0447\u043a\u0438", "\u0442\u043e\u0447\u0435\u043a"), human_duration(span)))]
    out.append("")
    rtts = [row[4] for row in points if row[4] > 0]
    # (заголовок, ряд, формат, расширенные параметры)
    specs = [
        ("\u0410\u043a\u0442\u0438\u0432\u043d\u044b\u0435 \u0441\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u044f", [row[1] for row in points], num, {}),
        ("\u0423\u043d\u0438\u043a\u0430\u043b\u044c\u043d\u044b\u0435 IP", [row[2] for row in points], num, {}),
        ("\u0422\u0440\u0430\u0444\u0438\u043a \u0432 \u0441\u0435\u043a\u0443\u043d\u0434\u0443", rate_series(points), human_rate, {}),
        ("ME RTT", rtts, ms, {"color_of": rtt_color, "status_of": rtt_status, "ranged": True}),
    ]
    axis = axis_width(specs)
    for title, values, fmt, extra in specs:
        out += graph(title, values, fmt, axis, **extra)
    out.append(note("\u0441\u043b\u0435\u0432\u0430 \u2014 {} \u043d\u0430\u0437\u0430\u0434, \u0441\u043f\u0440\u0430\u0432\u0430 \u2014 \u0441\u0435\u0439\u0447\u0430\u0441".format(human_duration(span))))
    out += wrap_note(
        "q \u2014 \u0432\u044b\u0445\u043e\u0434 \u0438\u0437 \u0436\u0438\u0432\u043e\u0433\u043e \u0440\u0435\u0436\u0438\u043c\u0430" if live
        else "\u0442\u043e\u0447\u043a\u0430 \u043a\u0430\u0436\u0434\u044b\u0435 ~25 \u0441 \u00b7 \u0436\u0438\u0432\u043e\u0439 \u0440\u0435\u0436\u0438\u043c: sudo mtdd-ctl metrics --watch"
    )
    return out


# --- Заголовок и общее состояние ----------------------------------------------

def overall(data, dcs):
    if not data.get("ready"):
        return "bad", "\u043d\u0435 \u0433\u043e\u0442\u043e\u0432"
    if dcs:
        up = sum(1 for dc in dcs if dc.get("connected"))
        if up == 0:
            return "bad", "\u043d\u0435\u0442 \u0441\u0432\u044f\u0437\u0438 \u0441 ME"
        if up < len(dcs):
            return "warn", "ME: {} \u0438\u0437 {} DC".format(up, len(dcs))
    return "ok", "\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442"


def header(data, dcs, live):
    status, text = overall(data, dcs)
    right = status_text(status, text)
    if live:
        right += "  " + GREEN + "\u25cf live" + RESET
    right += "  " + GRAY + time.strftime("%H:%M:%S") + RESET
    out = ["\n" + spread("  " + VIOLET + "\u258c" + RESET + " " + BOLD + "\u041c\u0435\u0442\u0440\u0438\u043a\u0438" + RESET, right, WIDTH)]
    build = data.get("build") or {}
    out += wrap_items([
        "\u0430\u043f\u0442\u0430\u0439\u043c {}".format(human_duration(data.get("uptime_seconds"))),
        "\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u0435\u0439 {} (\u0432\u043a\u043b. {})".format(num(data.get("users_total")), num(data.get("users_enabled"))),
        "\u0432\u0435\u0440\u0441\u0438\u044f {}".format(build.get("version", "?")),
        "\u0440\u0435\u0432\u0438\u0437\u0438\u044f {}".format(num(data.get("revision"))),
    ])
    return out


def ip_notes(data, history, prom):
    # Пояснения к карточке IP: что значит «активные» и откуда оценка.
    _, has_active = ip_rows(data, history)
    out = []
    if has_active:
        min_bytes = history.get("min_bytes", data.get("unique_ip_min_bytes"))
        if min_bytes is None:
            min_bytes = prom_scalar(prom, "mtdd_unique_ips_min_bytes")
        limit = " \u2265 " + human(min_bytes) if min_bytes else ""
        out += wrap_note("\u0430\u043a\u0442. \u2014 IP, \u043f\u0435\u0440\u0435\u0434\u0430\u0432\u0448\u0438\u0435{}; \u0432\u0438\u0434. \u2014 \u0432\u0441\u0435 \u0437\u0430\u043c\u0435\u0447\u0435\u043d\u043d\u044b\u0435 \u043f\u0440\u0438 \u0440\u0443\u043a\u043e\u043f\u043e\u0436\u0430\u0442\u0438\u0438".format(limit))
    period = ""
    started = (history.get("hour") or {}).get("started_at")
    if started:
        period = " \u00b7 \u0442\u0435\u043a\u0443\u0449\u0438\u0439 \u0447\u0430\u0441 \u0441 " + time.strftime("%H:%M UTC", time.gmtime(started))
    out += wrap_note("\u0447\u0430\u0441/\u0434\u0435\u043d\u044c/\u043d\u0435\u0434\u0435\u043b\u044f \u2014 \u043e\u0446\u0435\u043d\u043a\u0430 HyperLogLog, \u043e\u0448\u0438\u0431\u043a\u0430 \u00b1{:.1f}%{}".format(
        100.0 * float(history.get("relative_standard_error", 0.0325)), period))
    return out


# --- Таблицы и подробные секции -----------------------------------------------

# (ключ, заголовок, ширина, приоритет): при нехватке места уходят колонки
# с большим приоритетом; DC и состояние остаются всегда.
DC_COLUMNS = [
    ("dc", "DC", 5, 0),
    ("state", "\u0441\u043e\u0441\u0442\u043e\u044f\u043d\u0438\u0435", 10, 0),
    ("rtt", "RTT", 8, 1),
    ("ready", "ready/conn", 12, 2),
    ("clients", "\u043a\u043b\u0438\u0435\u043d\u0442\u044b", 9, 3),
    ("traffic", "\u0442\u0440\u0430\u0444\u0438\u043a", 11, 4),
    ("queue", "\u043e\u0447\u0435\u0440\u0435\u0434\u044c", 9, 5),
    ("target", "target", 8, 6),
]


def pick_columns():
    chosen, used = [], 0
    for column in sorted(DC_COLUMNS, key=lambda item: item[3]):
        if column[3] and used + column[2] > AVAIL:
            continue
        chosen.append(column)
        used += column[2]
    return [col for col in DC_COLUMNS if col in chosen]


def dc_values(dc):
    up = bool(dc.get("connected"))
    rtt = float(dc.get("ping_rtt_us", 0)) / 1000.0
    has_rtt = up and rtt > 0
    return {
        "dc": (str(dc.get("dc", "?")), GRAY),
        "state": (("\u2713 up" if up else "\u2717 down"), GREEN if up else RED),
        "rtt": ((ms(rtt) if has_rtt else "\u2014"), rtt_color(rtt) if has_rtt else ""),
        "ready": ("{}/{}".format(num(dc.get("ready_connections", 0)), num(dc.get("connections", 0))), ""),
        "clients": (num(dc.get("bound_clients", 0)), ""),
        "traffic": (human(float(dc.get("rx_bytes_total", 0)) + float(dc.get("tx_bytes_total", 0))), ""),
        "queue": ("{}/{}".format(num(dc.get("ready_queue_depth", 0)), num(dc.get("ready_queue_clients", 0))), ""),
        "target": (num(dc.get("pool_target", 0)), ""),
    }


def dc_order(dc):
    try:
        return (0, int(str(dc.get("dc", "other"))))
    except ValueError:
        return (1, 0)


def me_section(me, dcs):
    out = [section("ME / DC")]
    if not dcs:
        return out + [note("\u043d\u0435\u0442 \u0434\u0430\u043d\u043d\u044b\u0445: ME \u0435\u0449\u0451 \u043d\u0435 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u043b\u0441\u044f")]
    visible = [dc for dc in dcs if dc.get("connected") or dc.get("connections") or dc.get("pool_target")]
    visible = sorted(visible or dcs, key=dc_order)
    columns = pick_columns()
    out.append("  " + GRAY + "".join(cell(col[1], col[2]) for col in columns).rstrip() + RESET)
    for dc in visible:
        values = dc_values(dc)
        out.append("  " + "".join(cell(values[col[0]][0], col[2], values[col[0]][1]) for col in columns).rstrip())
    connected = sum(1 for dc in dcs if dc.get("connected"))
    out += wrap_items([
        "DC \u0432 \u0441\u0435\u0442\u0438: {} \u0438\u0437 {}".format(connected, len(dcs)),
        "\u0437\u0430\u043f\u0440\u043e\u0441\u043e\u0432 ME {}".format(num(me.get("requests_total"))),
        "\u043f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0439 {}".format(num(me.get("reconnects_total"))),
        "\u043e\u0448\u0438\u0431\u043e\u043a \u0441\u043e\u0437\u0434\u0430\u043d\u0438\u044f {}".format(num(sum(int(dc.get("creation_failures_total", 0)) for dc in dcs))),
    ])
    answers = sum(int(dc.get("proxy_ans_received_total", 0)) for dc in dcs)
    if answers:
        delivered = sum(int(dc.get("proxy_ans_delivered_total", 0)) for dc in dcs)
        dropped = sum(
            int(dc.get("proxy_ans_dropped_unknown_total", 0)) + int(dc.get("proxy_ans_dropped_other_total", 0))
            for dc in dcs
        )
        age = max((int(dc.get("last_proxy_ans_age_seconds", 0)) for dc in dcs), default=0)
        out += wrap_items([
            "proxy-answer: \u043f\u043e\u043b\u0443\u0447\u0435\u043d\u043e {}".format(num(answers)),
            "\u0434\u043e\u0441\u0442\u0430\u0432\u043b\u0435\u043d\u043e {}".format(num(delivered)),
            "\u043f\u043e\u0442\u0435\u0440\u044f\u043d\u043e {}".format(num(dropped)),
            "\u043f\u043e\u0441\u043b\u0435\u0434\u043d\u0438\u0439 \u043e\u0442\u0432\u0435\u0442 {} \u043d\u0430\u0437\u0430\u0434".format(human_duration(age)),
        ])
    return out


def connections_section(data, prom):
    out = [section("\u0421\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u044f")]
    backpressure = data.get("backpressure_events_total") or {}
    out += pairs([
        ("\u0432 \u0440\u0430\u0431\u043e\u0442\u0435", pnum(prom, "mtdd_handshakes_pending")),
        ("replay-\u043a\u044d\u0448", num(data.get("replay_cache_entries"))),
        ("backpressure c2s", num(backpressure.get("c2s"))),
        ("backpressure s2c", num(backpressure.get("s2c"))),
    ])
    handshakes = {}
    for labels, value in prom.get("mtdd_handshakes_total", []):
        handshakes[labels.get("result", "")] = int(value)
    parts = []
    for key, label in (("success", "\u0443\u0441\u043f\u0435\u0448\u043d\u043e"), ("failure", "\u043e\u0448\u0438\u0431\u043a\u0430"), ("timeout", "\u0442\u0430\u0439\u043c\u0430\u0443\u0442"), ("replay", "replay")):
        if key in handshakes:
            parts.append(num(handshakes[key]) + " " + label)
    if parts:
        out += wrap_items(["\u0440\u0443\u043a\u043e\u043f\u043e\u0436\u0430\u0442\u0438\u044f: " + parts[0]] + parts[1:])
    reasons = {}
    for labels, value in prom.get("mtdd_connections_rejected_total", []):
        if int(value):
            reasons[labels.get("reason", "other")] = int(value)
    if reasons:
        out += wrap_items(["\u043f\u0440\u0438\u0447\u0438\u043d\u044b \u043e\u0442\u043a\u0430\u0437\u0430: " + ", ".join(
            "{} {}".format(name, num(value)) for name, value in sorted(reasons.items()))])
    return out


def buffers_section(data, me, dcs, prom):
    buffers = data.get("buffer_bytes") or {}
    depth = sum(int(dc.get("ready_queue_depth", 0)) for dc in dcs)
    clients = sum(int(dc.get("ready_queue_clients", 0)) for dc in dcs)
    frames = sum(int(dc.get("frames_queued_bytes", 0)) for dc in dcs)
    outgoing = sum(int(dc.get("out_queued_bytes", 0)) for dc in dcs)
    return [section("\u0411\u0443\u0444\u0435\u0440\u044b \u0438 \u043e\u0447\u0435\u0440\u0435\u0434\u0438")] + pairs([
        ("relay", human(buffers.get("relay"))),
        ("pending write", human(buffers.get("pending_write"))),
        ("queued", human(buffers.get("queued"))),
        ("ME pending", human(me.get("pending_buffer_bytes"))),
        ("ready queue", "{} ({} \u043a\u043b.)".format(num(depth), num(clients))),
        ("frames / out", "{} / {}".format(human(frames), human(outgoing))),
        ("\u0431\u044e\u0434\u0436\u0435\u0442 \u0431\u0443\u0444\u0435\u0440\u043e\u0432", human(prom_scalar(prom, "mtdd_buffer_budget_bytes"))),
        ("\u043f\u0443\u043b \u043a\u043b\u0438\u0435\u043d\u0442\u043e\u0432", pnum(prom, "mtdd_client_pool_objects")),
    ])


def traffic_section(dcs):
    rx = sum(float(dc.get("rx_bytes_total", 0)) for dc in dcs)
    tx = sum(float(dc.get("tx_bytes_total", 0)) for dc in dcs)
    out = [section("\u0422\u0440\u0430\u0444\u0438\u043a")] + pairs([("\u043f\u0440\u0438\u043d\u044f\u0442\u043e", human(rx)), ("\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u043e", human(tx))])
    direct_active = sum(int(dc.get("direct_active", 0)) for dc in dcs)
    direct_accepted = sum(int(dc.get("direct_accepted_total", 0)) for dc in dcs)
    if direct_active or direct_accepted:
        out += wrap_items([
            "\u043f\u0440\u044f\u043c\u044b\u0435 DC: {} \u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0445".format(num(direct_active)),
            "{} \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u043e".format(num(direct_accepted)),
            "{} \u043e\u0448\u0438\u0431\u043e\u043a \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f".format(num(sum(int(dc.get("direct_connect_fail_total", 0)) for dc in dcs))),
        ])
    return out


def render(data, prom):
    live = os.environ.get("MTDD_LIVE") == "1"
    me = data.get("me") or {}
    dcs = me.get("dcs") or []
    history = data.get("unique_ip_history") or {}
    rows = history_load(history_path())
    rates = rate_series(rows[-HISTORY_POINTS:])

    out = header(data, dcs, live)
    out.append("")
    out += render_cards([
        connections_card(data),
        ips_card(data, history),
        traffic_card(dcs, rates),
        rtt_card(dcs),
    ])
    out += ip_notes(data, history, prom)
    out += dynamics(rows, live)
    out += connections_section(data, prom)
    out += buffers_section(data, me, dcs, prom)
    out += me_section(me, dcs)
    out += traffic_section(dcs)

    # Страховка: ни одна строка не должна переноситься терминалом.
    return "\n".join(clip(line, WIDTH) for line in "\n".join(out).split("\n"))


def main():
    path = os.environ.get("MTDD_JSON", "")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh).get("data", {})
    except (OSError, ValueError):
        print("  \u043d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u0440\u0430\u0437\u043e\u0431\u0440\u0430\u0442\u044c \u043e\u0442\u0432\u0435\u0442 API")
        return 1

    force = os.environ.get("MTDD_METRICS_FORCE") == "1"
    sample(data, force=force)
    if os.environ.get("MTDD_RECORD_ONLY") == "1":
        return 0
    prom = load_prom(os.environ.get("MTDD_METRICS_TXT", ""))
    print(render(data, prom))
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
}

url_host() { # url_host ХОСТ — хост для URL: wildcard -> loopback, IPv6 в скобках
    local host=$1
    [[ $host == 0.0.0.0 || $host == '::' || $host == '*' ]] && host=127.0.0.1
    [[ $host == *:* ]] && host="[$host]"
    printf '%s' "$host"
}

metrics_token_read() { # metrics_token_read ИМЯ-ПЕРЕМЕННОЙ — значение из credentials.env
    local name=$1
    [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
    sed -n "s|^\(export \)\{0,1\}${name}=\([A-Za-z0-9._~+=/-]\{16,\}\)\$|\2|p" "$MTDD_CREDS" 2>/dev/null | head -1
}

# Метрики Prometheus: сначала отдельный listener (metrics_host:metrics_port),
# затем устаревший GET /metrics на порту API с админским токеном.
metrics_fetch() { # metrics_fetch — печатает текст Prometheus или завершается ошибкой
    local port host token_env token= out
    # Ключа нет — у бинарника тот же дефолт 9091; старый бинарник даст fallback.
    port=$(cfg_get metrics_port 9091 2>/dev/null) || port=
    if [[ $port =~ ^[0-9]+$ ]] && ((port > 0)); then
        host=$(url_host "$(cfg_get metrics_host 127.0.0.1)")
        token_env=$(cfg_get metrics_token_env '' 2>/dev/null) || token_env=
        if [[ -n $token_env ]]; then
            token=$(metrics_token_read "$token_env") || token=
        fi
        # Токен передаётся через stdin (-K -), чтобы не светиться в списке процессов.
        if [[ -n $token ]]; then
            out=$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
                curl -fsS --max-time 5 -K - "http://${host}:${port}/metrics" 2>/dev/null) || out=
        else
            out=$(curl -fsS --max-time 5 "http://${host}:${port}/metrics" 2>/dev/null) || out=
        fi
        if [[ -n $out ]]; then
            printf '%s\n' "$out"
            return 0
        fi
    fi
    api GET /metrics 2>/dev/null
}

metrics_render() { # metrics_render JSON-ФАЙЛ [ФАЙЛ-МЕТРИК] — печатает дашборд
    local json=$1 txt=${2-} script rc=0
    script=$(mktemp) || return 1
    if ! metrics_python >"$script"; then
        rm -f -- "$script"
        err 'Не удалось подготовить рендер метрик'
        return 1
    fi
    MTDD_JSON=$json MTDD_METRICS_TXT=$txt MTDD_COLOR=$ui_color \
    MTDD_C_RESET=$reset MTDD_C_BOLD=$bold MTDD_C_DIM=$dim MTDD_C_GRAY=$gray \
    MTDD_C_ACCENT=$accent MTDD_C_VIOLET=$violet MTDD_C_GREEN=$green \
    MTDD_C_YELLOW=$yellow MTDD_C_RED=$red \
        python3 "$script" || rc=$?
    rm -f -- "$script"
    return $rc
}

metrics_record() { # metrics_record JSON — добавить точку в историю метрик
    local json=${1-} script data
    [[ -n $json && -d $MTDD_STATE ]] || return 0
    script=$(mktemp) || return 0
    data=$(mktemp) || { rm -f -- "$script"; return 0; }
    if metrics_python >"$script" 2>/dev/null; then
        printf '%s' "$json" >"$data"
        MTDD_JSON=$data MTDD_RECORD_ONLY=1 MTDD_HISTORY_FILE=$MTDD_METRICS_HISTORY \
            python3 "$script" >/dev/null 2>&1 || true
    fi
    rm -f -- "$script" "$data"
    return 0
}

metrics_watch_loop() { # metrics_watch_loop РАБОЧАЯ-ПАПКА — живой дашборд до q
    local work=$1 key
    while :; do
        if ((ui_color)); then printf '\033[H\033[2J'; fi
        api GET /v1/status 2>/dev/null >"$work/status.json" || true
        metrics_fetch 2>/dev/null >"$work/metrics.txt" || true
        if [[ -s $work/status.json ]]; then
            MTDD_LIVE=1 MTDD_METRICS_FORCE=1 MTDD_HISTORY_FILE=$work/live.tsv \
                metrics_render "$work/status.json" "$work/metrics.txt" || true
        else
            warn "API ($(api_endpoint)) не отвечает — повторяю…"
        fi
        if read -rsn1 -t 2 key </dev/tty; then
            case $key in q|Q) break ;; esac
        fi
    done
}

cmd_metrics() {
    local filter= watch=0 arg work rc=0
    for arg in "$@"; do
        case $arg in
            --watch|-w) watch=1 ;;
            --all) filter=all ;;
            '') ;;
            *) filter=$arg ;;
        esac
    done
    if [[ $filter == all ]]; then
        metrics_fetch 2>/dev/null || { err 'Не удалось получить метрики'; return 1; }
        return 0
    fi
    if [[ -n $filter ]]; then
        local out lines
        out=$(metrics_fetch 2>/dev/null) || { err 'Не удалось получить метрики'; return 1; }
        lines=$(printf '%s\n' "$out" | grep -E '^mtdd_' | grep -F -- "$filter" || true)
        [[ -n $lines ]] || { warn 'Метрики mtdd_ не найдены'; return 0; }
        printf '%s\n' "$lines"
        return 0
    fi
    work=$(mktemp -d) || { err 'Не удалось создать временный каталог'; return 1; }
    if ! api GET /v1/status 2>/dev/null >"$work/status.json" || [[ ! -s $work/status.json ]]; then
        rm -rf -- "$work"
        err "API ($(api_endpoint)) не отвечает; метрики недоступны"
        return 1
    fi
    metrics_fetch 2>/dev/null >"$work/metrics.txt" || true
    if ((watch)) && has_tty; then
        metrics_watch_loop "$work"
        rm -rf -- "$work"
        return 0
    fi
    MTDD_HISTORY_FILE=$MTDD_METRICS_HISTORY \
        metrics_render "$work/status.json" "$work/metrics.txt" || rc=$?
    rm -rf -- "$work"
    return $rc
}

cmd_host() {
    ((${#cargs[@]} >= 1)) || { err 'Использование: install.sh host АДРЕС [ПОРТ]'; return 1; }
    local host=$1 port=${2-} candidate
    valid_public_host "$host" || { err 'Неверный публичный адрес; укажите IP или DNS-имя'; return 1; }
    if [[ -n $port ]]; then
        valid_port "$port" || { err 'Порт должен быть в диапазоне 1–65535'; return 1; }
    fi
    candidate=$(mktemp /etc/mtdd/.config.XXXXXXXX)
    MTDD_NEW_HOST=$host MTDD_NEW_PORT=$port python3 - "$candidate" <<'PY' || { rm -f -- "$candidate"; err 'Не удалось обновить конфигурацию'; return 1; }
import json, os, sys
from pathlib import Path
config = json.loads(Path('/etc/mtdd/config.json').read_text())
config['public_host'] = os.environ['MTDD_NEW_HOST']
if os.environ['MTDD_NEW_PORT']:
    config['public_port'] = int(os.environ['MTDD_NEW_PORT'])
Path(sys.argv[1]).write_text(json.dumps(config, indent=2) + '\n')
PY
    chown root:mtdd "$candidate"
    chmod 0640 "$candidate"
    mv -f -- "$candidate" "$MTDD_CONF"
    ok "Публичный адрес: $host${port:+:$port}"
    if ! "$MTDD_BIN" --config "$MTDD_CONF" --check-config >/dev/null; then
        err 'Проверка конфигурации не пройдена'
        return 1
    fi
    systemctl restart "$MTDD_SERVICE" || { err 'Не удалось перезапустить службу'; return 1; }
    ok 'Служба перезапущена; новые ссылки:'
    cargs=()
    cmd_links
}

cmd_check_config() {
    [[ -x $MTDD_BIN ]] || { err "Бинарник не найден: $MTDD_BIN"; return 1; }
    "$MTDD_BIN" --config "$MTDD_CONF" --check-config \
        && ok 'Конфигурация корректна'
}

cmd_uninstall() {
    local force=${1-}
    if [[ ! -e $MTDD_UNIT && ! -e $MTDD_BIN && ! -e $MTDD_CONF ]]; then
        err 'Установка mtdd не найдена'
        return 1
    fi
    if [[ $force != --yes && $yes_flag != 1 ]]; then
        section 'mtdd · удаление'
        warn 'Будут остановлены служба и удалены бинарники.'
        confirm 'Продолжить удаление службы и бинарников?' \
            || { warn 'Удаление отменено'; return 1; }
    fi
    systemctl disable --now "$MTDD_SERVICE" 2>/dev/null || warn 'Служба уже неактивна или отсутствует'
    rm -f -- "$MTDD_UNIT"
    # Stopping the tuning unit restores exactly the interface values it set.
    systemctl disable --now "$MTDD_NETTUNE_SERVICE" 2>/dev/null || true
    rm -f -- "$MTDD_NETTUNE_UNIT" "$MTDD_NETTUNE" "$MTDD_BBR_MODULE_CONF"
    # WEB: copies of the certificate and our Caddy sites; Caddy itself stays.
    systemctl disable --now "$MTDD_CERT_UNIT.path" "$MTDD_CERT_UNIT.timer" 2>/dev/null || true
    rm -f -- "/etc/systemd/system/$MTDD_CERT_UNIT".{service,path,timer} "$MTDD_CERT_SYNC" "$MTDD_TLS_MODULE_CONF"
    # Selfsteal: the copy of the own domain's certificate.
    systemctl disable --now "$MTDD_OWN_CERT_UNIT.path" "$MTDD_OWN_CERT_UNIT.timer" 2>/dev/null || true
    rm -f -- "/etc/systemd/system/$MTDD_OWN_CERT_UNIT".{service,path,timer} "$MTDD_OWN_CERT_SYNC"
    if [[ -f $MTDD_CADDY_SNIPPET ]]; then
        rm -f -- "$MTDD_CADDY_SNIPPET"
        if [[ -f $MTDD_CADDY_FILE ]]; then
            if [[ -f $MTDD_CADDY_FILE.mtdd-backup ]]; then
                mv -f -- "$MTDD_CADDY_FILE.mtdd-backup" "$MTDD_CADDY_FILE"
            else
                sed -i '/^# Sites of the mtdd WEB proxy (mtdd installer)\.$/d; \#^import /etc/caddy/mtdd\.caddy$#d' "$MTDD_CADDY_FILE"
            fi
            systemctl reload caddy 2>/dev/null || true
        fi
        ok 'Сайты mtdd убраны из Caddy (сам Caddy и его сертификаты оставлены)'
    fi
    systemctl daemon-reload 2>/dev/null || true
    remove_ctl_links
    rm -f -- "$MTDD_BIN" "$MTDD_CTL"
    ok 'Служба, бинарник и менеджер mtdd-ctl удалены'
    local remove_state=0
    if [[ $force == --yes || $yes_flag == 1 ]]; then
        remove_state=1
    elif confirm 'Удалить конфигурацию, токен и пользователей (/etc/mtdd, /var/lib/mtdd)?'; then
        remove_state=1
    fi
    if ((remove_state)); then
        rm -rf -- /etc/mtdd "$MTDD_STATE" "$MTDD_SITE"
        getent passwd mtdd >/dev/null 2>&1 && userdel mtdd 2>/dev/null || true
        ok 'Конфигурация, токен и пользователи удалены'
    else
        warn "Сохранено: $MTDD_CONF, $MTDD_CREDS, $MTDD_STATE"
        warn 'Повторная установка подхватит сохранённые данные; для полной очистки удалите их вручную.'
    fi
    ok 'mtdd удалён с сервера'
}

# ---------------------------------------------------------------------------
# Меню управления
# ---------------------------------------------------------------------------
menu_read() { # menu_read ПЕРЕМЕННАЯ ПРИГЛАШЕНИЕ
    local answer
    printf '%s' "$2" >/dev/tty
    IFS= read -r answer </dev/tty || return 1
    printf -v "$1" '%s' "$answer"
}

menu_pause() {
    menu_read _ '  Нажмите Enter, чтобы продолжить… ' || true
}

menu_run() { # menu_run КОМАНДА [АРГУМЕНТЫ…] — не даёт set -e уронить меню
    printf '\n'
    set +e
    "$@"
    local rc=$?
    set -e
    ((rc == 0)) || warn "Команда завершилась с ошибкой (код $rc)"
    return 0
}

menu_ask_set() { # menu_ask_set ИМЯ ПОЛЕ ПОДСКАЗКА — спросить значение и применить
    local value
    menu_read value "  › $3: " || return 0
    menu_run cmd_users_set "$1" "$2" "$value"
}

menu_user_policy() { # menu_user_policy ИМЯ — политики одного пользователя
    local name=$1 choice
    valid_user_name "$name" || { err 'Неверное имя пользователя'; menu_pause; return 0; }
    while :; do
        menu_frame "Пользователь · $name" ''
        menu_row 1 'Подробности' 6 'Лимит скорости ↓'
        menu_row 2 'Срок действия' 7 'Заметка'
        menu_row 3 'Квота трафика' 8 'Включить'
        menu_row 4 'Лимит уникальных IP' 9 'Отключить'
        menu_row 5 'Лимит скорости ↑' 10 'Сбросить квоту'
        menu_row 11 'Лимит устройств' 12 'Устройства'
        menu_row 13 'Медиа-лимит ↓' 14 'Медиа-лимит ↑'
        menu_row 15 'Режимы ee · dd · web' 0 'Назад'
        menu_footer
        menu_read choice '  › ' || return 0
        case $choice in
            1) menu_run cmd_users_show "$name"; menu_pause ;;
            2) menu_ask_set "$name" expires_at 'Срок (ГГГГ-ММ-ДД или RFC 3339, Enter/none — бессрочно)'; menu_pause ;;
            3) menu_ask_set "$name" data_quota_bytes 'Квота (10G, 500M, 1T, байты; Enter/none — без лимита)'; menu_pause ;;
            4) menu_ask_set "$name" max_unique_ips 'Макс. уникальных IP (число; Enter/none — без лимита)'; menu_pause ;;
            5) menu_ask_set "$name" rate_limit_up_bytes_per_sec 'Скорость ↑ в секунду (например 2M, минимум 1K; Enter/none — без лимита)'; menu_pause ;;
            6) menu_ask_set "$name" rate_limit_down_bytes_per_sec 'Скорость ↓ в секунду (например 2M, минимум 1K; Enter/none — без лимита)'; menu_pause ;;
            7) menu_ask_set "$name" note 'Заметка (до 256 символов; Enter — очистить)'; menu_pause ;;
            8) menu_run cmd_users_action "$name" enable; menu_pause ;;
            9) menu_run cmd_users_action "$name" disable; menu_pause ;;
            10) menu_run cmd_users_action "$name" reset-quota; menu_pause ;;
            12) menu_run cmd_users_devices "$name"; menu_pause ;;
            13) menu_ask_set "$name" media_rate_limit_down_bytes_per_sec 'Медиа ↓ в секунду (например 1M; 0 — без личного лимита; Enter/none — как в конфиге)'; menu_pause ;;
            14) menu_ask_set "$name" media_rate_limit_up_bytes_per_sec 'Медиа ↑ в секунду (например 1M; 0 — без личного лимита; Enter/none — как в конфиге)'; menu_pause ;;
            11) menu_ask_set "$name" max_devices 'Макс. устройств (по auth_key_id; Enter/none — без лимита)'; menu_pause ;;
            15) menu_ask_set "$name" modes 'Режимы через запятую (ee,dd,web; Enter/none — все режимы сервера)'; menu_pause ;;
            0|q|Q) return 0 ;;
            *) : ;;
        esac
    done
}

menu_users() {
    local choice name
    while :; do
        menu_frame 'Пользователи' ''
        menu_row 1 'Список' 4 'Отключить'
        menu_row 2 'Добавить' 5 'Удалить'
        menu_row 3 'Включить' 6 'Новый секрет'
        menu_row 7 'Политики пользователя' 8 'Журнал аудита'
        menu_row 0 'Назад'
        menu_footer
        menu_read choice '  › ' || return 0
        case $choice in
            1)
                menu_run cmd_users_list
                menu_pause ;;
            2)
                menu_read name '  › Имя нового пользователя: ' || return 0
                if [[ -n $name ]]; then
                    menu_read user_secret '  › Секрет (32 hex; Enter — случайный): ' || return 0
                    menu_read modes '  › Режимы (ee,dd,web; Enter — все режимы сервера): ' || return 0
                    menu_run cmd_users_add "$name"
                    user_secret= modes=
                fi
                menu_pause ;;
            3)
                menu_read name '  › Имя пользователя: ' || return 0
                [[ -n $name ]] && menu_run cmd_users_set_enabled "$name" true 'включён'
                menu_pause ;;
            4)
                menu_read name '  › Имя пользователя: ' || return 0
                [[ -n $name ]] && menu_run cmd_users_set_enabled "$name" false 'отключён'
                menu_pause ;;
            5)
                menu_read name '  › Имя пользователя: ' || return 0
                if [[ -n $name ]] && confirm "Удалить пользователя $name? Ссылка перестанет работать"; then
                    menu_run cmd_users_remove "$name" --yes
                fi
                menu_pause ;;
            6)
                menu_read name '  › Имя пользователя: ' || return 0
                [[ -n $name ]] && menu_run cmd_users_rotate "$name"
                menu_pause ;;
            7)
                menu_read name '  › Имя пользователя: ' || return 0
                [[ -n $name ]] && menu_user_policy "$name" ;;
            8)
                menu_run cmd_audit 20
                menu_pause ;;
            0|q|Q) return 0 ;;
            *) : ;;
        esac
    done
}

menu_shaping() {
    local choice rule field value
    while :; do
        menu_frame 'Медиа-шейпинг' ''
        menu_row 1 'Правила и нагрузка' 3 'Вернуть из конфига'
        menu_row 2 'Изменить поле' 0 'Назад'
        menu_footer
        menu_read choice '  › ' || return 0
        case $choice in
            1) menu_run cmd_shaping_show; menu_pause ;;
            2)
                menu_read rule '  › Правило (1 — media_download ↓, 2 — media_upload ↑): ' || return 0
                case $rule in
                    1|'') rule=media_download ;;
                    2) rule=media_upload ;;
                esac
                menu_read field '  › Поле (user_kbps, total_kbps, burst_kib, dcs): ' || return 0
                menu_read value '  › Значение (кбит/с, КиБ или DC через запятую, all — все): ' || return 0
                [[ -n $field ]] && menu_run cmd_shaping_set "$rule" "$field" "$value"
                menu_pause ;;
            3)
                if confirm 'Сбросить изменения шейпинга из API и вернуть правила конфигурации?'; then
                    menu_run cmd_shaping_reset
                fi
                menu_pause ;;
            0|q|Q) return 0 ;;
            *) : ;;
        esac
    done
}

run_installer_channel() { # обновление бинарника из меню в изолированном подпроцессе
    local choice
    printf '  Каналы: 1) main — основной  2) dev — тестовый\n' >/dev/tty
    menu_read choice '  → Канал [main]: ' || return 0
    case $choice in
        2|dev) channel=dev ;;
        *) channel=main ;;
    esac
    channel_set=1
    printf '\n'
    set +e
    (set -e; run_install)
    local rc=$?
    set -e
    ((rc == 0)) || warn "Обновление завершилось с ошибкой (код $rc)"
    return 0
}

menu_frame() { # menu_frame ЗАГОЛОВОК [МЕТКА СПРАВА]
    printf '\n  %s▌%s %s' "$violet" "$reset" "$bold" >/dev/tty
    pad "${1-}" 40 >/dev/tty
    printf '%s%s\n  ' "$reset" "${2-}" >/dev/tty
    hr >/dev/tty
}
menu_row() { # menu_row НОМЕР ПУНКТ [НОМЕР ПУНКТ]
    printf '  %s%s%s  ' "$accent" "$1" "$reset" >/dev/tty
    pad "$2" 26 >/dev/tty
    if [[ -n ${3-} ]]; then
        printf '%s%s%s  %s\n' "$accent" "$3" "$reset" "$4" >/dev/tty
    else
        printf '\n' >/dev/tty
    fi
}
menu_footer() { printf '  ' >/dev/tty; hr >/dev/tty; }

cmd_menu() {
    mg_require_root || return 1
    mg_require_install || return 1
    mg_require_tools || return 1
    has_tty || die 'Меню требует терминала; используйте подкоманды (справка: --help)'
    local choice host port
    while :; do
        if ((ui_color)); then printf '\033[H\033[2J' >/dev/tty; fi
        banner 'управление прокси · MTProto / FakeTLS / WEB' >/dev/tty
        menu_frame 'Разделы' "$(service_badge)"
        menu_row 1 'Статус' 6 'Метрики · графики'
        menu_row 2 'Пользователи' 7 'Обновить бинарник'
        menu_row 3 'Ссылки' 8 'Публичный адрес'
        menu_row 4 'Журнал' 9 'Проверить конфигурацию'
        menu_row 5 'Перезапуск службы' 10 'Подозрительные адреса'
        menu_row 11 'Медиа-шейпинг' 12 'WEB-прокси'
        menu_row 13 'Режимы: ee · dd · web' 0 'Выход'
        menu_footer
        printf '  %sРаздел — цифра · q — выход%s\n\n' "$dim" "$reset" >/dev/tty
        menu_read choice '  › ' || break
        case $choice in
            1)
                menu_run cmd_status
                menu_pause ;;
            2) menu_users ;;
            3)
                menu_run cmd_links
                menu_pause ;;
            10)
                menu_run cmd_suspects list
                menu_pause ;;
            11) menu_shaping ;;
            12)
                menu_run cmd_web
                menu_pause ;;
            13) menu_modes ;;
            4)
                menu_run cmd_logs 50
                menu_pause ;;
            5)
                menu_run cmd_service restart
                menu_pause ;;
            6)
                menu_run cmd_metrics
                menu_pause ;;
            7)
                step 'Обновление скачает бинарник выбранного канала и перезапустит службу.'
                run_installer_channel
                break ;;
            8)
                menu_read host '  › Публичный IP или DNS: ' || break
                menu_read port '  › Публичный порт (Enter — не менять): ' || break
                if [[ -n $host ]]; then
                    menu_run cmd_host "$host" "$port"
                fi
                menu_pause ;;
            9)
                menu_run cmd_check_config
                menu_pause ;;
            0|q|Q) break ;;
            *) : ;;
        esac
    done
    printf '\n'
    ok 'Готово'
}

# ---------------------------------------------------------------------------
# Режим установки и обновления
# ---------------------------------------------------------------------------
init_base_url() {
    if [[ -z $base_url ]]; then base_url="https://github.com/$repo/releases/download"; fi
    case $base_url in
        https://*) ;;
        http://127.0.0.1:*|http://localhost:*) ;;
        *) die 'Зеркало должно использовать HTTPS (HTTP разрешён только для localhost)' ;;
    esac
    base_url=${base_url%/}
}

launcher_installed=0
src_desc=${BASH_SOURCE[0]:-}
if [[ -z $src_desc || $src_desc == /dev/stdin || $src_desc == /dev/fd/* || ! -f $src_desc ]]; then
    src_desc='install.sh'
fi

print_links_from_files() {
    python3 - <<'PY'
import json
from pathlib import Path
from urllib.parse import urlencode
config = json.loads(Path('/etc/mtdd/config.json').read_text())
users_path = Path(config['users_path'])
if not users_path.is_absolute():
    users_path = Path('/etc/mtdd') / users_path
users = json.loads(users_path.read_text())['users']
server = config.get('modes') or (['ee'] + (['web'] if (config.get('web') or {}).get('enabled') else []))
hosts = (config.get('web') or {}).get('hosts') or []
for user in users:
    modes = [m for m in server if not user.get('modes') or m in user['modes']]
    name = user['name'] + ('' if user['enabled'] else ' (disabled)')
    port = config.get('public_port', config['proxy_port'])
    if 'ee' in modes and config.get('tls_domain'):
        query = urlencode({'server': config['public_host'], 'port': port,
                           'secret': 'ee' + user['secret'] + config['tls_domain'].encode('ascii').hex()})
        print(f"  {name}: https://t.me/proxy?{query}")
    if 'dd' in modes:
        query = urlencode({'server': config['public_host'], 'port': port, 'secret': 'dd' + user['secret']})
        print(f"  {name} · dd: https://t.me/proxy?{query}")
    if 'web' in modes:
        for host in hosts:
            query = urlencode({'server': host, 'secret': 'dd' + user['secret']})
            print(f"  {name} · WEB: https://t.me/webproxy?{query}")
PY
}

# URL установщика для mtdd-ctl: ветка совпадает с выбранным каналом (main|dev).
# MTDD_LAUNCHER_URL — только для тестов.
launcher_source_url() {
    printf '%s' "${MTDD_LAUNCHER_URL:-https://raw.githubusercontent.com/$repo/$channel/install.sh}"
}

# Команда для ручной установки менеджера, если автоматическая не удалась.
launcher_manual_command() {
    printf 'sudo curl -fsSLo %s https://raw.githubusercontent.com/%s/%s/install.sh && sudo chmod 755 %s' \
        "$MTDD_CTL" "$repo" "$channel" "$MTDD_CTL"
}

# Файл похож на наш установщик: shebang и функция установки менеджера.
launcher_source_valid() {
    [[ -s $1 ]] && head -n 1 -- "$1" | grep -q '^#!/usr/bin/env bash' \
        && grep -q 'install_launcher_copy' "$1"
}

# fetch_launcher_source ПУТЬ: скачать установщик канала (3 попытки) и проверить его.
fetch_launcher_source() {
    local dest=$1 url
    url=$(launcher_source_url)
    for _ in 1 2 3; do
        if curl -fsSL --connect-timeout 20 -o "$dest" "$url" && launcher_source_valid "$dest"; then
            return 0
        fi
        sleep 1
    done
    rm -f -- "$dest"
    return 1
}

# Атомарная установка менеджера: временный файл в том же каталоге + mv -f,
# чтобы не портить запущенный скрипт (bash читает его постепенно).
install_launcher_file() {
    local src=$1 tmp
    tmp=$(mktemp "$(dirname -- "$MTDD_CTL")/.mtdd-ctl.XXXXXXXX") || return 1
    if install -m 0755 -- "$src" "$tmp" && chmod 0755 -- "$tmp" && mv -f -- "$tmp" "$MTDD_CTL"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# secure_path из sudo (пусто, если определить не удалось).
sudo_secure_path() {
    local value=
    if command -v sudo >/dev/null 2>&1; then
        value=$(sudo -V 2>/dev/null | sed -n "s/^[[:space:]]*Value to override user's \$PATH with:[[:space:]]*//p" | head -n 1 || true)
    fi
    if [[ -z $value ]]; then
        value=$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null \
            | sed -n 's/^[[:space:]]*Defaults.*secure_path[[:space:]]*=[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}.*/\1/p' \
            | head -n 1 || true)
    fi
    printf '%s' "$value"
}

path_has_dir() { # path_has_dir СПИСОК_ЧЕРЕЗ_ДВОЕТОЧИЕ КАТАЛОГ
    case ":$1:" in *":$2:"*) return 0 ;; *) return 1 ;; esac
}

# Если /usr/local/bin нет в secure_path sudo (RHEL/Alma/Rocky/CentOS/Fedora),
# делаем симлинк, чтобы работало `sudo mtdd-ctl`.
ensure_sudo_visibility() {
    local sp link_dir=/usr/sbin link
    sp=$(sudo_secure_path)
    if [[ -n $sp ]]; then
        path_has_dir "$sp" /usr/local/bin && return 0
        if ! path_has_dir "$sp" /usr/sbin && path_has_dir "$sp" /usr/bin; then link_dir=/usr/bin; fi
    fi
    [[ -d $link_dir ]] || return 0
    link=$link_dir/mtdd-ctl
    if [[ -L $link && $(readlink -- "$link") == "$MTDD_CTL" ]]; then
        return 0
    fi
    if [[ -e $link || -L $link ]]; then
        warn "$link уже существует и не наш; sudo mtdd-ctl может не найтись, используйте sudo $MTDD_CTL"
        return 0
    fi
    if ln -s -- "$MTDD_CTL" "$link"; then
        ok "secure_path sudo без /usr/local/bin: создана ссылка $link"
    else
        warn "Не удалось создать ссылку $link; используйте sudo $MTDD_CTL"
    fi
}

remove_ctl_links() {
    local link
    for link in /usr/sbin/mtdd-ctl /usr/bin/mtdd-ctl; do
        if [[ -L $link && $(readlink -- "$link") == "$MTDD_CTL" ]]; then rm -f -- "$link"; fi
    done
}

# Итоговая проверка: находит ли `sudo mtdd-ctl` менеджер при secure_path.
verify_launcher_resolves() {
    local sp
    sp=$(sudo_secure_path)
    [[ -n $sp ]] || sp=/sbin:/bin:/usr/sbin:/usr/bin
    if env -i PATH="$sp" bash -c 'command -v mtdd-ctl' >/dev/null 2>&1; then
        return 0
    fi
    warn "'sudo mtdd-ctl' не найдёт команду (secure_path: $sp)"
    warn "Используйте абсолютный путь: sudo $MTDD_CTL"
    return 1
}

install_launcher_copy() {
    local src=${BASH_SOURCE[0]:-}
    local self_copy="$work/mtdd-ctl.src"
    if [[ -z $src || $src == /dev/stdin || $src == /dev/fd/* || ! -f $src ]] || [[ $src -ef $MTDD_CTL ]]; then
        # Конвейер или запуск самого mtdd-ctl: берём свежий установщик нужного канала.
        if fetch_launcher_source "$self_copy"; then
            src=$self_copy
            ok "Копия установщика получена из репозитория (канал $channel)"
        else
            if [[ -x $MTDD_CTL ]]; then
                launcher_installed=1
                warn "Не удалось обновить mtdd-ctl, оставлена прежняя версия ($MTDD_CTL)"
                warn "Обновить вручную: $(launcher_manual_command)"
                ensure_sudo_visibility
                return 0
            fi
            warn '!!! mtdd-ctl НЕ УСТАНОВЛЕН: не удалось скачать install.sh из репозитория'
            warn "!!! Установите менеджер вручную: $(launcher_manual_command)"
            return 0
        fi
    fi
    if install_launcher_file "$src"; then
        launcher_installed=1
        ok "Менеджер управления: sudo mtdd-ctl ($MTDD_CTL)"
    else
        warn 'Не удалось установить mtdd-ctl; управление доступно через этот же скрипт'
        warn "Установите вручную: $(launcher_manual_command)"
        return 0
    fi
    ensure_sudo_visibility
}

# Откуда качать бинарник и SHA256SUMS:
#   main             — последний релиз vX.Y.Z (GitHub: releases/latest);
#   main --version   — неизменяемый релиз vX.Y.Z;
#   dev              — релиз channel-dev, CI перезаливает его при каждой сборке.
# Зеркало (--base-url) повторяет каталоги релизов: vX.Y.Z/, channel-dev/ и
# latest/ — копию последнего релиза main.
release_url() {
    local version=$release_version
    if [[ -n $version ]]; then
        [[ $version =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
            die 'Для --version укажите версию вида 1.2.3'
        [[ $channel == main ]] || die '--version выбирает релиз main; канал dev не версионируется'
        printf '%s/v%s' "$base_url" "${version#v}"
    elif [[ $channel == dev ]]; then
        printf '%s/channel-dev' "$base_url"
    elif [[ $base_url == "https://github.com/$repo/releases/download" ]]; then
        printf 'https://github.com/%s/releases/latest/download' "$repo"
    else
        printf '%s/latest' "$base_url"
    fi
}

download_and_stage() {
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    asset=mtdd-linux-x86_64
    url=$(release_url)
    if [[ -n $release_version ]]; then
        step "Скачиваю бинарник и контрольную сумму релиза v${release_version#v}…"
    elif [[ $channel == dev ]]; then
        step 'Скачиваю бинарник и контрольную сумму канала dev…'
    else
        step 'Скачиваю бинарник и контрольную сумму последнего релиза main…'
    fi
    spin --quiet 'Скачивание бинарника' \
        curl -fsSL --retry 3 --connect-timeout 20 "$url/$asset" -o "$work/$asset" \
        || die 'Не удалось скачать бинарник; проверьте доступность release-канала'
    spin --quiet 'Скачивание контрольных сумм' \
        curl -fsSL --retry 3 --connect-timeout 20 "$url/SHA256SUMS" -o "$work/SHA256SUMS" \
        || die 'Не удалось скачать контрольные суммы'
    step 'Проверяю SHA-256 скачанного бинарника…'
    digest=$(awk -v name="$asset" '$2 == name {print $1; count++} END {if (count != 1) exit 1}' "$work/SHA256SUMS") || die 'Некорректный файл контрольных сумм'
    [[ $digest =~ ^[[:xdigit:]]{64}$ ]] || die 'Некорректная контрольная сумма SHA-256'
    printf '%s  %s\n' "$digest" "$work/$asset" | sha256sum -c - >/dev/null || die 'Контрольная сумма бинарника не совпадает'
    target_dir=$(dirname -- "$output")
    [[ -d $target_dir ]] || die "Каталог назначения не существует: $target_dir"
    staged=$(mktemp "$target_dir/.mtdd.XXXXXXXX")
    trap 'rm -rf -- "$work"; rm -f -- "$staged"' EXIT
    install -m 0755 "$work/$asset" "$staged"
}

wait_for_mtdd_health() {
    local attempt response consecutive=0
    for attempt in 1 2 3 4 5; do
        if systemctl is-active --quiet "$MTDD_SERVICE" &&
            response=$(api GET /v1/health 2>/dev/null) &&
            python3 -c 'import json, sys
doc = json.load(sys.stdin)
sys.exit(not (doc.get("ok", True) is True and doc["data"]["status"] == "ok"))' \
                <<<"$response" 2>/dev/null; then
            consecutive=$((consecutive + 1))
            if ((consecutive >= 2)); then return 0; fi
        else
            consecutive=0
        fi
        if ((attempt < 5)); then sleep 1; fi
    done
    return 1
}

# Keep only installer-owned files. The running service may still be writing
# users, quotas and other state; never overwrite those with a stale snapshot.
begin_update() {
    local path index
    update_files=("$MTDD_BIN" "$MTDD_CONF" "$MTDD_CREDS" "$MTDD_UNIT" "$MTDD_CTL")
    if [[ -n $modes ]]; then
        update_files+=("$MTDD_CADDY_FILE" "$MTDD_CADDY_SNIPPET"
            "$MTDD_WEB_TLS"/{key,cert}.pem "$MTDD_OWN_TLS"/{key,cert}.pem
            "$MTDD_CERT_SYNC" "$MTDD_OWN_CERT_SYNC"
            "/etc/systemd/system/$MTDD_CERT_UNIT".{service,path,timer}
            "/etc/systemd/system/$MTDD_OWN_CERT_UNIT".{service,path,timer})
    fi
    mkdir -m 0700 "$work/previous"
    for index in "${!update_files[@]}"; do
        path=${update_files[index]}
        if [[ -e $path || -L $path ]]; then
            cp -a -- "$path" "$work/previous/$index"
        fi
    done
    update_pending=1
}

restore_update_file() {
    local path=$1 saved="$work/previous/$2" dir
    if [[ ! -e $saved && ! -L $saved ]]; then
        # In an EXIT trap Bash 5.2's bare return can inherit the failed
        # update's status instead of reporting whether cleanup succeeded.
        rm -f -- "$path" || return 1
        return 0
    fi
    # Rename on the target filesystem, including for a running executable.
    dir=$(mktemp -d "${path%/*}/.rollback.XXXXXXXX") || return 1
    if ! cp -a -- "$saved" "$dir/file" || ! mv -fT -- "$dir/file" "$path"; then
        rm -rf -- "$dir"
        return 1
    fi
    rmdir "$dir"
}

finish_install() {
    local rc=$1 index failed=0
    rm -f -- "$staged" "${config_candidate:-}" "${modes_candidate:-}" || true
    if ((update_pending)); then
        err 'Обновление не удалось. Возвращаю предыдущую версию mtdd…'
        for index in "${!update_files[@]}"; do
            restore_update_file "${update_files[index]}" "$index" || failed=1
        done
        if ((failed)); then
            err "Не удалось восстановить все файлы. Резервная копия: $work/previous"
            exit 1
        fi
        if [[ -n $modes ]]; then
            systemctl daemon-reload || warn 'Не удалось перечитать файлы systemd'
            systemctl reload caddy 2>/dev/null || true
        fi
        if ((restart_pending)); then
            if systemctl daemon-reload && systemctl restart "$MTDD_SERVICE" && wait_for_mtdd_health; then
                ok 'Предыдущая версия mtdd восстановлена и работает.'
            else
                err 'Файлы восстановлены, но служба не прошла проверку. См. journalctl -u mtdd -n 50'
            fi
        fi
        rc=1
    fi
    rm -rf -- "$work"
    exit "$rc"
}

run_install() {
    init_base_url
    banner 'установка прокси · MTProto · FakeTLS · WEB'
    ((EUID == 0)) || die 'Для установки службы нужны права root: запустите через sudo'
    [[ $output == /usr/local/bin/mtdd ]] || die '--output доступен только вместе с --binary-only'
    for cmd in python3 systemctl useradd getent; do need "$cmd"; done
    [[ -d /run/systemd/system ]] || die 'Для установки службы требуется systemd'
    if [[ -e $MTDD_CONF || -e $MTDD_CREDS ]]; then
        [[ -f $MTDD_CONF && -f $MTDD_CREDS ]] ||
            die 'Предыдущая установка неполная; сохраните и проверьте /etc/mtdd перед повтором'
        fresh=0
    else
        fresh=1
        needs_dialog=0
        if [[ -n $modes ]]; then
            modes=$(normalize_modes "$modes") || die 'Режимы: список из ee, dd, web через запятую (например ee,web)'
        fi
        # Диалог — когда чего-то не хватает; без --modes режим по умолчанию ee.
        if [[ -z $ad_tag ]] || { has_mode "${modes:-ee}" ee && [[ -z $domain ]]; } ||
            { has_mode "${modes:-ee}" web && [[ -z $web_domain ]]; }; then
            needs_dialog=1
        fi
        [[ ! -e $MTDD_STATE/users.json ]] || die 'Найдены существующие пользователи; перезапись запрещена'
        section 'Настройка прокси'
        if ((needs_dialog)); then
            has_tty || die 'Для новой установки укажите --domain (для ee), --web-domain (для web) и --ad-tag либо запустите установщик в терминале'
            if ((!channel_set)); then
                printf '  Каналы: main — основной, dev — тестовый\n\n' >/dev/tty
                prompt channel 'Канал сборки (main/dev)' "$channel"
                [[ $channel == main || $channel == dev ]] || die 'Для --branch укажите main или dev'
            fi
            if ((!modes_set)); then
                printf '  Режимы: ee — FakeTLS (маскировка под TLS чужого сайта), dd — обычная\n' >/dev/tty
                printf '  обфускация без TLS (легко распознаётся DPI), web — WEB-прокси через свой\n' >/dev/tty
                printf '  домен и сайт (нужна A-запись на этот сервер и порт 443)\n\n' >/dev/tty
                prompt modes 'Режимы через запятую' "${modes:-ee}"
                modes=$(normalize_modes "$modes") || die 'Режимы: список из ee, dd, web через запятую (например ee,web)'
            fi
            if has_mode "$modes" ee; then
                if ((selfsteal)); then
                    step 'Свой домен FakeTLS (selfsteal) — A-запись на этот сервер, сайт отвечает mtdd.'
                else
                    step 'FakeTLS-домен — маскировка, а не адрес вашего сервера.'
                fi
                [[ -n $domain ]] || prompt domain 'Домен FakeTLS'
            fi
            if has_mode "$modes" web; then
                step 'WEB-домен — ваш собственный домен с A-записью на этот сервер.'
                [[ -n $web_domain ]] || prompt web_domain 'Домен WEB-прокси'
            fi
            # Рекламный тег необязателен: пусто — прокси без спонсорского канала.
            [[ -n $ad_tag ]] || prompt ad_tag 'Рекламный тег Telegram (32 hex, Enter — пропустить)' ""
            ((!port_set)) && prompt proxy_port 'TCP-порт прокси' "$proxy_port"
            ((!user_set)) && prompt user_name 'Имя первого пользователя' "$user_name"
        fi
        modes=${modes:-ee}
        if has_mode "$modes" ee; then
            [[ -n $domain ]] || die 'Режим ee: укажите домен FakeTLS через --domain'
        fi
        if has_mode "$modes" web; then
            [[ -n $web_domain ]] || die 'Режим web: укажите свой домен через --web-domain'
        fi
    fi
    if ((fresh)); then
        [[ -z $ad_tag || ( $ad_tag =~ ^[[:xdigit:]]{32}$ && $ad_tag != 00000000000000000000000000000000 ) ]] || die 'Тег должен содержать 32 hex-символа и не состоять из нулей (или быть пустым)'
        valid_port "$proxy_port" || die 'Порт прокси должен быть в диапазоне 1–65535'
        [[ $user_name =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die 'Имя пользователя: 1–32 символа A–Z, a–z, 0–9, _ или -'
        [[ -z $domain ]] || valid_dns_name "$domain" || die 'Неверное DNS-имя FakeTLS'
        [[ -z $user_secret ]] || valid_secret "$user_secret" || die 'Секрет: 32 шестнадцатеричных символа'
        user_secret=${user_secret,,}
        if has_mode "$modes" web; then
            web_domain=${web_domain,,}
            valid_dns_name "$web_domain" || die 'Неверное DNS-имя WEB-прокси'
            [[ ${public_port:-$proxy_port} == 443 ]] ||
                die 'Режим web работает только на порту 443 (ссылки tg://webproxy не несут порта)'
        fi
        selfsteal_inputs "" 0
    elif [[ -n $modes ]] || ((selfsteal)); then
        # Обновление с --modes (или --selfsteal): недостающее берём из текущей конфигурации.
        [[ -n $modes ]] || modes=$(config_modes) || die 'Не удалось прочитать конфигурацию'
        modes=$(normalize_modes "$modes") || die 'Режимы: список из ee, dd, web через запятую (например ee,web)'
        mode_inputs_from_config
    fi
    if ((!fresh)) && [[ -z $public_host ]]; then
        public_host=$(python3 -c "import json; print(json.load(open('$MTDD_CONF')).get('public_host', ''))") || die 'Не удалось прочитать существующую конфигурацию'
    fi
    if [[ -z $public_host ]]; then
        step 'Определяю внешний IPv4-адрес…'
        public_host=$(curl -4fsS --connect-timeout 3 --max-time 5 https://api.ipify.org 2>/dev/null || true)
        if ! valid_public_host "$public_host"; then public_host=; fi
        if [[ -z $public_host ]]; then
            if has_tty; then
                prompt public_host 'Публичный IP или DNS сервера'
            else
                die 'Не удалось определить публичный IP; укажите --public-host'
            fi
        fi
    fi
    valid_public_host "$public_host" || die 'Неверный публичный адрес; укажите IP или DNS-имя'
    if [[ -n $public_port ]]; then
        valid_port "$public_port" || die 'Публичный порт должен быть в диапазоне 1–65535'
    fi
    section 'Параметры установки'
    if ((fresh)); then
        step "Новая установка · канал: $channel · режимы: ${modes//,/, }"
        if [[ -n $selfsteal_host ]]; then
            step "FakeTLS (ee): $selfsteal_host · свой сайт (selfsteal): TLS отвечает сам mtdd, сертификат через Caddy"
        elif has_mode "$modes" ee; then
            step "FakeTLS (ee): $domain · маскировка проб: релей по SNI на реальный сайт"
        fi
        has_mode "$modes" dd && warn 'dd: обфускация без TLS — работает там, где DPI не фильтрует'
        has_mode "$modes" web && step "WEB: https://$web_domain · сертификат Let's Encrypt через Caddy"
        step "Локальный порт: $proxy_port · пользователь: $user_name"
    else
        step "Обновление · канал: $channel · пользователи и токен сохраняются"
        [[ -n $modes ]] && step "Режимы: ${modes//,/, }"
    fi
    step "Публичный адрес для ссылок: $public_host${public_port:+:$public_port}"

    download_and_stage
    update_pending=0
    restart_pending=0
    config_candidate=
    modes_candidate=
    trap 'finish_install "$?"' EXIT
    if ((!fresh)); then begin_update; fi
    # Менеджер ставим сразу после проверки бинарника: сбой запуска службы ниже
    # (set -e) не должен оставить сервер без mtdd-ctl.
    install_launcher_copy

    if ! getent passwd mtdd >/dev/null; then
        useradd --system --user-group --home-dir "$MTDD_STATE" --shell /usr/sbin/nologin mtdd
    fi
    step 'Создаю конфигурацию и проверяю её…'
    install -d -m 0750 -o root -g mtdd /etc/mtdd
    install -d -m 0700 -o mtdd -g mtdd "$MTDD_STATE"
    if ((fresh)); then
        MTDD_INSTALL_DOMAIN=$domain MTDD_INSTALL_TAG=$ad_tag MTDD_INSTALL_PORT=$proxy_port \
        MTDD_INSTALL_USER=$user_name MTDD_INSTALL_SECRET=$user_secret \
        MTDD_PUBLIC_HOST=$public_host MTDD_PUBLIC_PORT=$public_port python3 - <<'PY'
import json
import os
import secrets
from pathlib import Path

config = {"proxy_host": "0.0.0.0", "proxy_port": int(os.environ["MTDD_INSTALL_PORT"]),
          "control_host": "127.0.0.1", "control_port": 9090,
          "api_token_env": "MTDD_API_TOKEN",
          "users_path": "/var/lib/mtdd/users.json"}
if os.environ["MTDD_INSTALL_DOMAIN"]:
    config["tls_domain"] = os.environ["MTDD_INSTALL_DOMAIN"]
if os.environ.get("MTDD_INSTALL_TAG"):
    config["ad_tag"] = os.environ["MTDD_INSTALL_TAG"]
config["public_host"] = os.environ["MTDD_PUBLIC_HOST"]
if os.environ["MTDD_PUBLIC_PORT"]:
    config["public_port"] = int(os.environ["MTDD_PUBLIC_PORT"])
users = {"version": 1, "revision": 1, "users": [{"name": os.environ["MTDD_INSTALL_USER"],
         "secret": os.environ["MTDD_INSTALL_SECRET"] or secrets.token_hex(16), "enabled": True,
         "max_connections": None, "generation": 1}]}
Path('/etc/mtdd/config.json').write_text(json.dumps(config, indent=2) + '\n')
Path('/etc/mtdd/credentials.env').write_text(''.join(
    f'{name}={secrets.token_hex(32)}\n'
    for name in ('MTDD_API_TOKEN', 'MTDD_API_READ_TOKEN', 'MTDD_METRICS_TOKEN')))
Path('/var/lib/mtdd/users.json').write_text(json.dumps(users, indent=2) + '\n')
PY
        chown root:mtdd /etc/mtdd/config.json
        chmod 0640 /etc/mtdd/config.json
        chown root:root /etc/mtdd/credentials.env
        chmod 0600 /etc/mtdd/credentials.env
        chown mtdd:mtdd "$MTDD_STATE/users.json"
        chmod 0600 "$MTDD_STATE/users.json"
        write_mode_config "$MTDD_CONF" "$MTDD_CONF"
    else
        # Обновление: дописываем недостающие токены, существующие значения не трогаем.
        python3 - "$MTDD_CREDS" <<'PY'
import re
import secrets
import sys

path = sys.argv[1]
with open(path, 'r+') as f:  # открытие на месте сохраняет владельца и режим файла
    text = f.read()
    add = ''
    for name in ('MTDD_API_READ_TOKEN', 'MTDD_METRICS_TOKEN'):
        if not re.search(r'^(export\s+)?' + name + r'=', text, re.M):
            add += f'{name}={secrets.token_hex(32)}\n'
    if add:
        if text and not text.endswith('\n'):
            add = '\n' + add
        f.write(add)
PY
    fi
    if [[ -n $modes ]]; then
        mode_sites_setup
        if ((!fresh)); then
            modes_candidate=$(mktemp /etc/mtdd/.config.XXXXXXXX)
            write_mode_config "$MTDD_CONF" "$modes_candidate"
            chown root:mtdd "$modes_candidate"
            chmod 0640 "$modes_candidate"
            mv -f -- "$modes_candidate" "$MTDD_CONF"
        fi
    fi
    config_candidate=$(mktemp /etc/mtdd/.config.XXXXXXXX)
    # Отдельные токены read/metrics и файл расхода квот знает только новый бинарник:
    # сначала пробуем конфиг с ними, при отказе (старый канал) — без них.
    local scoped
    for scoped in 1 0; do
        MTDD_SCOPED_TOKENS=$scoped MTDD_PUBLIC_HOST=$public_host MTDD_PUBLIC_PORT=$public_port \
            python3 - "$config_candidate" <<'PY'
import json, os, sys
from pathlib import Path
config = json.loads(Path('/etc/mtdd/config.json').read_text())
config['public_host'] = os.environ['MTDD_PUBLIC_HOST']
if os.environ['MTDD_PUBLIC_PORT']:
    config['public_port'] = int(os.environ['MTDD_PUBLIC_PORT'])
# Capacity defaults for thousands of concurrent clients. Only missing keys are
# filled, so an operator's explicit values survive every update. The relay
# buffer budget is left to the binary, which sizes it from the memory the
# service may use (a quarter of RAM or of its cgroup limit). Earlier installers
# wrote a quarter of RAM capped at 1 GiB; that exact value is the installer's,
# not the operator's, so it is dropped to let the binary size it again.
try:
    ram = next(int(l.split()[1]) * 1024 for l in open('/proc/meminfo') if l.startswith('MemTotal:'))
except (OSError, StopIteration, ValueError):
    ram = 0
if ram and config.get('global_buffer_bytes') == max(64 << 20, min(ram // 4, 1 << 30)):
    del config['global_buffer_bytes']
config.setdefault('me_connections_per_dc', 16)
scoped = {'api_read_token_env': 'MTDD_API_READ_TOKEN', 'metrics_token_env': 'MTDD_METRICS_TOKEN',
          'usage_state_path': '/var/lib/mtdd/usage.json'}
if os.environ['MTDD_SCOPED_TOKENS'] == '1':
    for key, value in scoped.items():
        config.setdefault(key, value)
else:
    for key in scoped:
        config.pop(key, None)
Path(sys.argv[1]).write_text(json.dumps(config, indent=2) + '\n')
PY
        if "$staged" --config "$config_candidate" --check-config >/dev/null 2>&1; then break; fi
        ((scoped)) && continue
        "$staged" --config "$config_candidate" --check-config >/dev/null || die 'Проверка конфигурации не пройдена'
    done
    chown root:mtdd "$config_candidate"
    chmod 0640 "$config_candidate"
    mv -f -- "$config_candidate" "$MTDD_CONF"
    mv -f -- "$staged" "$output"
    tune_kernel
    tune_network
    install -d -m 0755 /etc/systemd/system
    install -m 0644 /dev/stdin "$MTDD_UNIT" <<'EOF'
[Unit]
Description=mtdd MTProto proxy
After=network-online.target caddy.service
Wants=network-online.target

[Service]
Type=simple
User=mtdd
Group=mtdd
EnvironmentFile=/etc/mtdd/credentials.env
ExecStart=/usr/local/bin/mtdd --config /etc/mtdd/config.json
# systemctl reload mtdd: re-read me_clients_per_writer/me_connections_per_dc
# without dropping clients (other settings still need a restart).
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
TasksMax=4096
OOMScoreAdjust=-200
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mtdd

[Install]
WantedBy=multi-user.target
EOF
    restart_pending=1
    systemctl daemon-reload
    step 'Запускаю службу systemd…'
    systemctl enable --now "$MTDD_SERVICE"
    if ((!fresh)); then
        systemctl restart "$MTDD_SERVICE" || die 'Не удалось перезапустить службу mtdd'
        wait_for_mtdd_health || die 'Служба mtdd не прошла проверку /v1/health'
        update_pending=0
        if [[ -n $modes && $selfsteal_state == 0 ]]; then own_cert_sync_remove; fi
    fi
    section 'Готово · ссылки для Telegram'
    ok "Бинарник: $channel · служба: mtdd"
    warn 'Ссылки содержат секреты. Передавайте их только своим пользователям.'
    printf '\n'
    print_links_from_files
    printf '\n'
    if ((launcher_installed)); then
        if verify_launcher_resolves; then
            step 'Управление: sudo mtdd-ctl (меню)'
        else
            step "Управление: sudo $MTDD_CTL (меню)"
        fi
    else
        step 'Управление: sudo bash '"$src_desc"' (то же меню, что и mtdd-ctl)'
    fi
    step 'Состояние:  sudo systemctl status mtdd'
    step 'Журнал:     sudo journalctl -u mtdd -f'
    step 'Настройки:  /etc/mtdd/config.json'
    step 'API-токен:  /etc/mtdd/credentials.env (только root)'
    warn 'Откройте публичный TCP-порт в firewall и настройте NAT при необходимости.'
    line
}

# ---------------------------------------------------------------------------
# Режимы и WEB-прокси: Caddy выпускает сертификат и отдаёт сайт-приманку,
# mtdd сам отвечает по HTTPS на порту прокси с копией сертификата (kTLS).
# ---------------------------------------------------------------------------

# web_dns_check ДОМЕН АДРЕС — предупреждает, если A-запись домена не на сервере.
web_dns_check() {
    local host=$1 expected=$2 resolved
    resolved=$(python3 - "$host" <<'PY' 2>/dev/null || true
import socket, sys
try:
    print(" ".join(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET)})))
except OSError:
    pass
PY
)
    if [[ -z $resolved ]]; then
        warn "$host пока не резолвится; сертификат выпускается, только когда A-запись указывает на этот сервер"
    elif [[ -n $expected && " $resolved " != *" $expected "* ]]; then
        warn "$host указывает на $resolved, а не на $expected — сертификат не выпустится"
    fi
}

ensure_caddy() {
    command -v caddy >/dev/null 2>&1 && return 0
    command -v apt-get >/dev/null 2>&1 ||
        die 'WEB: нужен Caddy (https://caddyserver.com/docs/install); установите его и повторите'
    step 'WEB: устанавливаю Caddy из официального репозитория…'
    local keyring=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
    local list=/etc/apt/sources.list.d/caddy-stable.list
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq debian-keyring debian-archive-keyring \
        apt-transport-https curl gnupg >/dev/null
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o "$keyring"
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt -o "$list"
    chmod 0644 "$keyring" "$list"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy >/dev/null
    command -v caddy >/dev/null 2>&1 || die 'WEB: Caddy не установился'
}

# Пакетный Caddyfile по умолчанию (одна страница-заглушка на :80) заменяем
# строкой import; свой Caddyfile оператора дополняем ею (с резервной копией).
caddy_wire_snippet() {
    local backup=
    if [[ -f $MTDD_CADDY_FILE ]] && grep -Eq '^[[:space:]]*import[[:space:]]+/etc/caddy/mtdd\.caddy[[:space:]]*$' "$MTDD_CADDY_FILE"; then
        :
    elif [[ ! -f $MTDD_CADDY_FILE ]] || python3 - "$MTDD_CADDY_FILE" <<'PY'
import re, sys
text = "\n".join(l.split("#", 1)[0] for l in open(sys.argv[1]).read().splitlines())
sys.exit(0 if re.sub(r"\s+", " ", text).strip() in (
    "", ":80 { root * /usr/share/caddy file_server }") else 1)
PY
    then
        if [[ -f $MTDD_CADDY_FILE ]]; then
            backup="$MTDD_CADDY_FILE.mtdd-backup"
            cp -a -- "$MTDD_CADDY_FILE" "$backup"
        fi
        install -d -m 0755 /etc/caddy
        printf '# Sites of the mtdd WEB proxy (mtdd installer).\nimport %s\n' "$MTDD_CADDY_SNIPPET" >"$MTDD_CADDY_FILE"
        chmod 0644 "$MTDD_CADDY_FILE"
    else
        backup="$MTDD_CADDY_FILE.mtdd-backup"
        cp -a -- "$MTDD_CADDY_FILE" "$backup"
        printf '\n# Sites of the mtdd WEB proxy (mtdd installer).\nimport %s\n' "$MTDD_CADDY_SNIPPET" >>"$MTDD_CADDY_FILE"
    fi
    if ! caddy validate --config "$MTDD_CADDY_FILE" --adapter caddyfile >/dev/null 2>&1; then
        [[ -n $backup ]] && mv -f -- "$backup" "$MTDD_CADDY_FILE"
        die "WEB: Caddy не принял конфигурацию; проверьте: caddy validate --config $MTDD_CADDY_FILE"
    fi
}

# sites_setup ХОСТ… — kTLS и Caddy: сертификаты хостов (HTTP-01 на порту 80)
# и сайт-приманка на loopback. Caddy не стоит в пути данных: порт прокси
# держит mtdd, а Caddy видит только выпуск сертификата и запросы к приманке.
sites_setup() {
    local host
    if ! modprobe tls 2>/dev/null && [[ ! -d /sys/module/tls ]]; then
        die 'Нет модуля ядра tls (kTLS); нужно ядро Linux 4.13+ с CONFIG_TLS'
    fi
    install -d -m 0755 "$(dirname "$MTDD_TLS_MODULE_CONF")"
    printf 'tls\n' >"$MTDD_TLS_MODULE_CONF"
    chmod 0644 "$MTDD_TLS_MODULE_CONF"
    ensure_caddy
    if [[ ! -e $MTDD_SITE ]]; then
        install -d -m 0755 "$MTDD_SITE"
        cat >"$MTDD_SITE/index.html" <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Welcome</title></head>
<body><main><h1>Welcome</h1><p>This site is being set up.</p></main></body></html>
HTML
        chmod 0644 "$MTDD_SITE/index.html"
    fi
    local email_line=
    [[ -n $acme_email ]] && email_line=$'\n\t\t\temail '"$acme_email"
    install -d -m 0755 /etc/caddy
    {
        printf '# mtdd sites (written by the mtdd installer; rewritten on reinstall).\n'
        printf '# mtdd owns the public HTTPS port: Caddy only issues the certificates and\n'
        printf '# serves the decoy site, both on loopback, plus port 80 for issuance.\n'
        for host in "$@"; do
            cat <<EOF

# Port 80: certificate issuance (HTTP-01) and the redirect to HTTPS.
http://$host {
	redir https://{host}{uri} permanent
}

# Holds the certificate for $host; mtdd gets a copy (mtdd-*cert-sync).
https://$host:18443 {
	bind 127.0.0.1
	tls {
		issuer acme {$email_line
			disable_tlsalpn_challenge
		}
	}
	respond 404
}
EOF
        done
        cat <<EOF

# The decoy site: what everyone but Telegram sees on these hosts, behind
# mtdd's own TLS. Any Host (mtdd passes the visitor's), loopback only; no
# Server header (the TLS in front is mtdd's, not Caddy's).
http://:18081 {
	bind 127.0.0.1
	header -Server
	root * $MTDD_SITE
	file_server
}
EOF
    } >"$MTDD_CADDY_SNIPPET"
    chmod 0644 "$MTDD_CADDY_SNIPPET"
    caddy_wire_snippet
    systemctl enable caddy >/dev/null 2>&1 || true
    systemctl reload caddy 2>/dev/null || systemctl restart caddy || die 'Не удалось запустить Caddy'
}

# cert_sync_setup СКРИПТ ЮНИТ ХОСТ КАТАЛОГ — копия сертификата хоста из Caddy
# в КАТАЛОГ для mtdd (группа mtdd): сразу (ждёт выпуска до 3 минут), затем по
# изменению файлов Caddy и раз в сутки. mtdd перечитывает файлы сам.
cert_sync_setup() {
    local script=$1 unit=$2 host=$3 dest=$4 waited=0 crt
    install -d -m 0755 "$(dirname "$script")" /etc/systemd/system
    install -m 0755 /dev/stdin "$script" <<EOF
#!/bin/sh
# Copies the certificate Caddy keeps for $host to where mtdd reads it
# (mtdd notices the change and reloads it). mtdd installer.
set -eu
host=$host
data=\${MTDD_CADDY_DATA:-$MTDD_CADDY_DATA}
crt=\$(ls -t "\$data"/certificates/*/"\$host"/"\$host".crt 2>/dev/null | head -n 1)
[ -n "\$crt" ] || { echo "$(basename "$script"): no certificate for \$host yet" >&2; exit 1; }
key=\${crt%.crt}.key
install -d -m 0750 -o root -g mtdd $dest
install -m 0640 -o root -g mtdd "\$key" $dest/key.pem.new
install -m 0640 -o root -g mtdd "\$crt" $dest/cert.pem.new
mv -f $dest/key.pem.new $dest/key.pem
mv -f $dest/cert.pem.new $dest/cert.pem
EOF
    step "Жду сертификат Let's Encrypt для $host (до 3 минут)…"
    until MTDD_CADDY_DATA=$MTDD_CADDY_DATA "$script" 2>/dev/null; do
        ((waited < ${MTDD_CERT_WAIT_SECONDS:-180})) ||
            die "Сертификат для $host не получен. Проверьте A-запись домена и что порт 80 открыт; журнал: journalctl -u caddy"
        sleep 3
        waited=$((waited + 3))
    done
    crt=$(ls -t "$MTDD_CADDY_DATA"/certificates/*/"$host"/"$host".crt | head -n 1)
    install -m 0644 /dev/stdin "/etc/systemd/system/$unit.service" <<EOF
[Unit]
Description=Copy the certificate of $host from Caddy for mtdd

[Service]
Type=oneshot
ExecStart=$script
EOF
    install -m 0644 /dev/stdin "/etc/systemd/system/$unit.path" <<EOF
[Unit]
Description=Watch the certificate of $host kept by Caddy

[Path]
PathChanged=$crt
PathChanged=${crt%.crt}.key
Unit=$unit.service

[Install]
WantedBy=multi-user.target
EOF
    install -m 0644 /dev/stdin "/etc/systemd/system/$unit.timer" <<EOF
[Unit]
Description=Daily copy of the certificate of $host (renewals the path unit missed)

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
Unit=$unit.service

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$unit.path" "$unit.timer" >/dev/null 2>&1 || true
    ok "Сертификат для $host получен"
}

# own_cert_sync_remove — selfsteal выключен: копия сертификата больше не нужна.
own_cert_sync_remove() {
    systemctl disable --now "$MTDD_OWN_CERT_UNIT.path" "$MTDD_OWN_CERT_UNIT.timer" 2>/dev/null || true
    rm -f -- "/etc/systemd/system/$MTDD_OWN_CERT_UNIT".{service,path,timer} "$MTDD_OWN_CERT_SYNC"
    rm -rf -- "$MTDD_OWN_TLS"
}

# mode_sites_setup — сертификаты и приманка для WEB-домена (режим web) и своего
# домена FakeTLS (selfsteal_host). Без них ничего не делает.
mode_sites_setup() {
    local hosts=()
    has_mode "$modes" web && hosts+=("$web_domain")
    if [[ -n $selfsteal_host ]] && ! { has_mode "$modes" web && [[ $selfsteal_host == "$web_domain" ]]; }; then
        hosts+=("$selfsteal_host")
    fi
    ((${#hosts[@]})) || return 0
    if has_mode "$modes" web; then
        section 'WEB-прокси'
        step "WEB: домен $web_domain · сертификат Let's Encrypt через Caddy, HTTPS отвечает сам mtdd"
        web_dns_check "$web_domain" "$public_host"
    fi
    if [[ -n $selfsteal_host ]]; then
        section 'Свой сайт FakeTLS (selfsteal)'
        step "ee: домен $selfsteal_host · сертификат Let's Encrypt через Caddy, TLS сайта отвечает сам mtdd"
        web_dns_check "$selfsteal_host" "$public_host"
    fi
    sites_setup "${hosts[@]}"
    if has_mode "$modes" web; then
        cert_sync_setup "$MTDD_CERT_SYNC" "$MTDD_CERT_UNIT" "$web_domain" "$MTDD_WEB_TLS"
    fi
    if [[ -n $selfsteal_host ]]; then
        cert_sync_setup "$MTDD_OWN_CERT_SYNC" "$MTDD_OWN_CERT_UNIT" "$selfsteal_host" "$MTDD_OWN_TLS"
    fi
}

# selfsteal_inputs ТЕКУЩИЙ_TLS_DOMAIN ЕСТЬ_OWN_TLS — свой домен FakeTLS после
# --selfsteal и --domain: включить (selfsteal_state=1), оставить как есть
# (пусто) или убрать own_tls (0), если ee выключен или домен FakeTLS сменился
# без --selfsteal.
selfsteal_inputs() {
    local current_domain=$1 current_own=$2
    selfsteal_host= selfsteal_state=
    if ((selfsteal)); then
        has_mode "$modes" ee || die '--selfsteal: свой сайт отвечает за домен FakeTLS, нужен режим ee'
        [[ -n $domain ]] || die '--selfsteal: укажите свой домен через --domain'
        selfsteal_host=${domain,,}
        selfsteal_state=1
    elif ((current_own)); then
        if ! has_mode "$modes" ee || [[ -n $domain && ${domain,,} != "${current_domain,,}" ]]; then
            warn 'Свой сайт FakeTLS (own_tls) выключается: режим ee убран или домен FakeTLS сменён'
            selfsteal_state=0
        else
            selfsteal_host=${current_domain,,}
        fi
    fi
}

# mode_inputs_from_config — для смены режимов на установленном сервере:
# домен FakeTLS и домен WEB, не заданные параметрами, берутся из конфигурации.
mode_inputs_from_config() {
    local current
    current=$(python3 - "$MTDD_CONF" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
hosts = (config.get("web") or {}).get("hosts") or [""]
print(config.get("tls_domain", ""))
print(hosts[0])
print(config.get("public_port") or config.get("proxy_port") or "")
print(1 if config.get("own_tls") else 0)
PY
) || die 'Не удалось прочитать конфигурацию'
    local current_domain current_web current_port current_own
    { IFS= read -r current_domain; IFS= read -r current_web; IFS= read -r current_port; IFS= read -r current_own; } <<<"$current"
    domain=${domain:-$current_domain}
    web_domain=${web_domain:-$current_web}
    web_domain=${web_domain,,}
    if has_mode "$modes" ee; then
        [[ -n $domain ]] || die 'Режим ee: укажите домен FakeTLS через --domain'
        valid_dns_name "$domain" || die 'Неверное DNS-имя FakeTLS'
    fi
    if has_mode "$modes" web; then
        [[ -n $web_domain ]] || die 'Режим web: укажите свой домен через --web-domain'
        valid_dns_name "$web_domain" || die 'Неверное DNS-имя WEB-прокси'
        [[ ${public_port:-$current_port} == 443 ]] ||
            die 'Режим web работает только на порту 443 (ссылки tg://webproxy не несут порта)'
    fi
    selfsteal_inputs "$current_domain" "$current_own"
}

# write_mode_config ИСТОЧНИК ЦЕЛЬ — конфигурация с режимами MODES (ee,dd,web):
# tls_domain из TLS_DOMAIN (если задан), раздел web для WEB_DOMAIN.
write_mode_config() {
    MODES=$modes TLS_DOMAIN=$domain WEB_DOMAIN=$web_domain SELFSTEAL=$selfsteal_state \
        OWN_TLS_DIR=$MTDD_OWN_TLS python3 - "$1" "$2" <<'PY'
import json, os, sys
from pathlib import Path
config = json.loads(Path(sys.argv[1]).read_text())
modes = os.environ["MODES"].split(",")
# Plain FakeTLS needs no "modes" key (binaries before modes reject it).
if modes != ["ee"] or "modes" in config:
    config["modes"] = modes
if os.environ["TLS_DOMAIN"]:
    config["tls_domain"] = os.environ["TLS_DOMAIN"]
# Selfsteal: mtdd is the site of tls_domain (own_tls), Caddy's decoy behind it.
if os.environ["SELFSTEAL"] == "1":
    config["tls_domain"] = config["tls_domain"].lower()
    own = os.environ["OWN_TLS_DIR"]
    config["own_tls"] = {"cert_path": own + "/cert.pem", "key_path": own + "/key.pem",
                         "site": "127.0.0.1:18081"}
elif os.environ["SELFSTEAL"] == "0":
    config.pop("own_tls", None)
web = config.get("web")
if "web" in modes or web is not None:
    web = config.setdefault("web", {})
    web.pop("enabled", None)  # "modes" decides
    if os.environ["WEB_DOMAIN"]:
        web["hosts"] = [os.environ["WEB_DOMAIN"]]
    if "web" in modes:
        defaults = {
            "listen": "127.0.0.1:18080", "decoy": "127.0.0.1:18081",
            "tls_cert_path": "/etc/mtdd/web-tls/cert.pem", "tls_key_path": "/etc/mtdd/web-tls/key.pem",
            # Anti-DPI on the WEB carrier (docs/web-proxy.md): rotation,
            # padding to size buckets, coalescing of small messages.
            "rotate_kib_min": 4096, "rotate_kib_max": 16384,
            "rotate_seconds_min": 120, "rotate_seconds_max": 600,
            "pad_bucket_max_bytes": 4096, "coalesce_ms": 5,
        }
        for key, value in defaults.items():
            web.setdefault(key, value)
Path(sys.argv[2]).write_text(json.dumps(config, indent=2) + "\n")
PY
}

# Ядро по умолчанию рассчитано на сотни соединений: очередь приёма, число
# orphan-сокетов и лимит памяти TCP быстро упираются в потолок при тысячах
# клиентов (ListenOverflows, «too many orphaned sockets», обрывы рукопожатий).
# Лимиты только повышаем, таймаут и число повторов ограничиваем сверху,
# tcp_tw_reuse включаем только при нулевом значении.
tune_kernel() {
    local conf=/etc/sysctl.d/99-mtdd-load.conf
    step 'Настраиваю параметры ядра для большого числа клиентов…'
    install -d -m 0755 /etc/sysctl.d "$(dirname "$MTDD_BBR_MODULE_CONF")"
    if ! python3 - "$conf" "$MTDD_BBR_MODULE_CONF" <<'PY'
import os, subprocess, sys
from pathlib import Path

def read(key):
    try:
        return Path('/proc/sys/' + key.replace('.', '/')).read_text().split()
    except OSError:
        return None

def memory_restricted(ram):
    # Host-wide limits cannot be sized from a container's memory budget.
    root = Path('/sys/fs/cgroup')
    paths = {root: '', root / 'memory': ''}
    try:
        groups = Path('/proc/self/cgroup').read_text().splitlines()
    except FileNotFoundError:
        groups = []
    for line in groups:
        _, names, path = line.split(':', 2)
        if not names or 'memory' in names.split(','):
            if '..' in Path(path).parts:
                return True
            paths[root / 'memory' if names else root] = path.lstrip('/')
    for base, relative in paths.items():
        filename = 'memory.max' if base == root else 'memory.limit_in_bytes'
        directory = base / relative
        while True:
            try:
                limit = (directory / filename).read_text().strip()
                if limit != 'max' and int(limit) <= ram:
                    return True
            except FileNotFoundError:
                pass
            if directory == base:
                break
            directory = directory.parent
    return False

try:
    ram = next(int(l.split()[1]) * 1024 for l in open('/proc/meminfo') if l.startswith('MemTotal:'))
    page_size = os.sysconf('SC_PAGE_SIZE')
    pages = ram // page_size if ram > 0 and page_size > 0 and not memory_restricted(ram) else 0
    ram_mib = ram // (1024 * 1024) if pages else 0
except (OSError, StopIteration, ValueError, IndexError):
    pages = 0
    ram_mib = 0
wanted = {
    'net.core.somaxconn': ('max', [16384]),
    'net.ipv4.tcp_max_syn_backlog': ('max', [16384]),
    'net.core.netdev_max_backlog': ('max', [16384]),
    'net.core.netdev_budget': ('max', [600]),
    'net.core.netdev_budget_usecs': ('max', [8000]),
    # FIN, не подтверждённый ушедшим клиентом, не должен висеть минутами.
    'net.ipv4.tcp_orphan_retries': ('low', [3]),
    'net.ipv4.tcp_fin_timeout': ('low', [15]),
    'net.ipv4.tcp_tw_reuse': ('set', [2]),
    # Не сбрасывать cwnd после короткого простоя на долгоживущих MTProto/ME-потоках.
    'net.ipv4.tcp_slow_start_after_idle': ('zero', [0]),
    # Ограничивать неотправленный хвост в kernel sendbuf (меньше bufferbloat и RAM).
    'net.ipv4.tcp_notsent_lowat': ('low', [32768]),
    'net.ipv4.tcp_mtu_probing': ('set', [1]),
    'net.ipv4.tcp_syncookies': ('set', [1]),
    'net.ipv4.ip_local_port_range': ('range', [10240, 65535]),
}
if pages:
    # Масштабируем orphan-лимит от объёма RAM: слишком высокий лимит на малых VPS
    # рискует исчерпать несвопируемую память ядра при шторме закрытий.
    wanted['net.ipv4.tcp_max_orphans'] = ('max', [max(16384, min(ram_mib * 32, 262144))])
    wanted['net.ipv4.tcp_max_tw_buckets'] = ('max', [max(65536, min(ram_mib * 64, 262144))])
    wanted['net.ipv4.tcp_mem'] = ('max', [pages // 16, pages // 8, pages // 4])
    # Потолок явных SO_RCVBUF/SO_SNDBUF, а не выделение памяти: общие UDP-сокеты
    # WebRTC просят по 4 МиБ (docs/webrtc-transport.md), а без CAP_NET_ADMIN ядро
    # урезает их до rmem_max/wmem_max (обычно 208 КиБ). Малым хостам — меньше.
    buffer_max = 4 << 20 if ram_mib >= 1024 else 2 << 20
    wanted['net.core.rmem_max'] = ('max', [buffer_max])
    wanted['net.core.wmem_max'] = ('max', [buffer_max])
lines = []
for key, (mode, target) in wanted.items():
    current = read(key)
    if current is None:
        continue
    try:
        current = [int(v) for v in current]
    except ValueError:
        continue
    if len(current) != len(target):
        continue
    if mode == 'max':
        value = [max(c, t) for c, t in zip(current, target)]
    elif mode == 'low':
        # 0 means "kernel default" for orphan_retries; any smaller positive wins.
        value = [t if c == 0 or c > t else c for c, t in zip(current, target)]
        if key == 'net.ipv4.tcp_fin_timeout':
            value = [min(c, t) for c, t in zip(current, target)]
    elif mode == 'zero':
        value = [0]
    elif mode == 'range':
        value = [min(current[0], target[0]), max(current[1], target[1])]
    else:
        value = target if current[0] == 0 else current
    lines.append('%s = %s' % (key, ' '.join(str(v) for v in value)))
# BBR + fq pacing, если оператор не выбрал иной алгоритм, чем cubic/reno (bbr —
# это наш же выбор с прошлого запуска: строки остаются). В
# tcp_available_congestion_control видны только загруженные модули, поэтому
# tcp_bbr сначала подгружаем; без модуля (контейнер, ядро без BBR) остаётся
# прежний алгоритм. Подгруженные модули пишутся в modules-load.d.
def load_module(name):
    try:
        return subprocess.run(['modprobe', '-q', name], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

avail_cc = read('net.ipv4.tcp_available_congestion_control')
cur_cc = read('net.ipv4.tcp_congestion_control')
cur_qdisc = read('net.core.default_qdisc')
modules = []
if avail_cc is not None and cur_cc and cur_cc[0] in ('cubic', 'reno', 'bbr'):
    if load_module('tcp_bbr'):
        avail_cc = read('net.ipv4.tcp_available_congestion_control') or avail_cc
        if 'bbr' in avail_cc:
            modules.append('tcp_bbr')
    if 'bbr' in avail_cc:
        if cur_qdisc and cur_qdisc[0] in ('pfifo_fast', 'fq_codel', 'mq', 'noqueue', 'fq'):
            if load_module('sch_fq'):
                modules.append('sch_fq')
            lines.append('net.core.default_qdisc = fq')
        lines.append('net.ipv4.tcp_congestion_control = bbr')
Path(sys.argv[1]).write_text(
    '# Managed by the mtdd installer; capacity limits are floors, FIN timeout and retries are capped.\n' + '\n'.join(lines) + '\n')
module_conf = Path(sys.argv[2])
if modules:
    module_conf.write_text('# Managed by the mtdd installer: BBR and fq pacing for 99-mtdd-load.conf.\n'
                           + '\n'.join(modules) + '\n')
else:
    try:
        module_conf.unlink()
    except FileNotFoundError:
        pass
PY
    then
        warn 'Не удалось подготовить параметры ядра; продолжаю без них'
        return 0
    fi
    chmod 0644 "$conf"
    if [[ -f $MTDD_BBR_MODULE_CONF ]]; then
        chmod 0644 "$MTDD_BBR_MODULE_CONF"
    fi
    # Контейнеры и песочницы часто запрещают запись в sysctl: это не ошибка.
    if ! sysctl -q -p "$conf" >/dev/null 2>&1; then
        warn 'Часть параметров ядра применить не удалось (контейнер или ограничения хоста)'
    fi
}

# Настройки сетевого интерфейса не хранятся в sysctl.d и сбрасываются при
# перезагрузке, поэтому их применяет отдельная служба mtdd-nettune при каждом
# старте. Она сама определяет интерфейсы маршрутов по умолчанию, пропускает
# ядра без нужных параметров и значения, которые оператор уже изменил, а при
# остановке возвращает только то, что поставила сама. Отключение:
# systemctl disable --now mtdd-nettune.
tune_network() {
    local was_installed=0
    [[ -f $MTDD_NETTUNE_UNIT ]] && was_installed=1
    step 'Настраиваю обработку сетевых прерываний (mtdd-nettune)…'
    install -d -m 0755 "$(dirname "$MTDD_NETTUNE")" /etc/systemd/system
    install -m 0755 /dev/stdin "$MTDD_NETTUNE" <<'NETTUNE'
#!/bin/sh
# mtdd-nettune: per-interface network tuning that sysctl.d cannot persist.
#   start  apply to the interfaces that carry the default routes
#   stop   restore exactly the values this script changed
# Each knob is skipped when the kernel lacks it or the operator already set a
# non-default value, so the script is safe on any Linux host.
set -u
SYSFS=${MTDD_NETTUNE_SYSFS:-/sys}
STATE=${MTDD_NETTUNE_STATE:-/run/mtdd-nettune}

ifaces() {
    { ip -4 route show default 2>/dev/null; ip -6 route show default 2>/dev/null; } |
        awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | sort -u
}

# set_if_default FILE DEFAULT VALUE: write VALUE only while FILE still holds
# the kernel default, and remember the previous value for "stop".
set_if_default() {
    file=$1 default=$2 value=$3
    [ -w "$file" ] || return 0
    current=$(cat "$file" 2>/dev/null) || return 0
    [ "$current" = "$default" ] || return 0
    if echo "$value" > "$file" 2>/dev/null; then
        printf '%s %s %s\n' "$file" "$current" "$value" >> "$STATE/restore"
    fi
}

start() {
    # The journal is appended to, never truncated: a second start without a
    # stop must not lose the record of what the first one changed.
    mkdir -p "$STATE" && touch "$STATE/restore" || exit 0
    for dev in $(ifaces); do
        net="$SYSFS/class/net/$dev"
        [ -d "$net" ] || continue
        # NAPI IRQ deferral (Linux 5.10+): after a busy poll the driver keeps
        # the IRQ masked and drains again from a 1 ms timer. Far fewer
        # interrupts and larger GRO batches under load; an idle link still
        # interrupts immediately. Measured on a 2 vCPU virtio host: 1 ms beat
        # 0.2 ms by ~17% process CPU per Gbit; 2 ms only moved work between
        # process and softirq while adding latency.
        set_if_default "$net/napi_defer_hard_irqs" 0 2
        set_if_default "$net/gro_flush_timeout" 0 1000000
        # No RPS/RFS: on a single-queue 2 vCPU virtio node it only added
        # softirq (+3 points) without lowering whole-machine CPU per Gbit.
    done
}

stop() {
    [ -f "$STATE/restore" ] || return 0
    # Revert only values still equal to what start wrote: a later operator
    # change is kept.
    while read -r file old new; do
        [ -w "$file" ] || continue
        [ "$(cat "$file" 2>/dev/null)" = "$new" ] && echo "$old" > "$file" 2>/dev/null
    done < "$STATE/restore"
    rm -f "$STATE/restore"
}

case ${1:-start} in
    start) start ;;
    stop) stop ;;
    *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
exit 0
NETTUNE
    install -m 0644 /dev/stdin "$MTDD_NETTUNE_UNIT" <<UNIT
[Unit]
Description=mtdd network interface tuning (NAPI IRQ deferral)
After=network-online.target
Wants=network-online.target
Before=$MTDD_SERVICE

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$MTDD_NETTUNE start
ExecStop=$MTDD_NETTUNE stop

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload 2>/dev/null || true
    # Operator opt-out (systemctl disable --now mtdd-nettune) survives updates:
    # an already installed but disabled tuner is left off.
    if ((was_installed)) && ! systemctl is-enabled --quiet "$MTDD_NETTUNE_SERVICE" 2>/dev/null; then
        step 'mtdd-nettune выключен оператором — оставляю выключенным'
        return 0
    fi
    # restart = stop (restore) + start (apply), so an update re-evaluates.
    if ! { systemctl enable "$MTDD_NETTUNE_SERVICE" >/dev/null 2>&1 &&
           systemctl restart "$MTDD_NETTUNE_SERVICE" >/dev/null 2>&1; }; then
        warn 'Настройку сетевого интерфейса применить не удалось (контейнер или ограничения хоста)'
    fi
}

# ---------------------------------------------------------------------------
# Диспетчер
# ---------------------------------------------------------------------------
# Тестовый хук: подключить функции без запуска (MTDD_INSTALLER_SOURCE_ONLY=1 source install.sh).
if [[ ${MTDD_INSTALLER_SOURCE_ONLY:-} == 1 ]]; then return 0 2>/dev/null || exit 0; fi
for cmd_dep in curl sha256sum awk mktemp install; do need "$cmd_dep"; done
if [[ -n $command ]]; then
    case $command in
        help) usage; exit 0 ;;
        menu) mg_require_root && mg_require_install && mg_require_tools && cmd_menu ;;
        status) mg_require_root && mg_require_install && mg_require_tools && cmd_status ;;
        service) mg_require_root && mg_require_install && mg_require_tools && cmd_service "${cargs[0]-}" ;;
        start) mg_require_root && mg_require_install && mg_require_tools && cmd_service start ;;
        stop) mg_require_root && mg_require_install && mg_require_tools && cmd_service stop ;;
        restart) mg_require_root && mg_require_install && mg_require_tools && cmd_service restart ;;
        logs) mg_require_root && mg_require_install && mg_require_tools && cmd_logs "${cargs[0]-}" ;;
        users) mg_require_root && mg_require_install && mg_require_tools && cmd_users "${cargs[@]}" ;;
        links) mg_require_root && mg_require_install && mg_require_tools && cmd_links "${cargs[@]}" ;;
        web) mg_require_root && mg_require_install && mg_require_tools && cmd_web ;;
        modes) mg_require_root && mg_require_install && mg_require_tools && cmd_modes ;;
        shaping) mg_require_root && mg_require_install && mg_require_tools && cmd_shaping "${cargs[@]}" ;;
        suspects) mg_require_root && mg_require_install && mg_require_tools && cmd_suspects "${cargs[@]}" ;;
        rotate) mg_require_root && mg_require_install && mg_require_tools && cmd_rotate "${cargs[@]}" ;;
        metrics) mg_require_root && mg_require_install && mg_require_tools && cmd_metrics "${cargs[@]}" ;;
        host) mg_require_root && mg_require_install && mg_require_tools && cmd_host "${cargs[@]}" ;;
        check-config) mg_require_root && mg_require_install && cmd_check_config ;;
        uninstall) mg_require_root && cmd_uninstall "${cargs[0]-}" ;;
    esac
    exit $?
fi

# Установленная система и запуск без единого аргумента — меню управления.
# Запуск с флагами сохраняет прежнее поведение: установка или обновление.
if ((invocation_args == 0)) && mg_installed; then
    if mg_require_root && mg_require_tools; then
        cmd_menu
        exit $?
    fi
    exit 1
fi

[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'Поддерживается только Linux x86_64'
[[ $channel == main || $channel == dev ]] || die 'Для --branch укажите main или dev'
init_base_url
if [[ -n $release_version ]]; then release_url >/dev/null; fi  # формат — до любых действий
if ((binary_only)); then
    banner 'загрузка бинарника · MTProto / FakeTLS'
    step "Скачивание бинарника · канал: $channel"
    download_and_stage
    mv -f -- "$staged" "$output"
    ok "Бинарник $channel установлен: $output"
    exit 0
fi
run_install
