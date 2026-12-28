# SADP Router — поиск Hikvision/HiLook из Web UI на Entware Keenetic

Лёгкий аналог Windows-утилиты **SADP 3.0.4.9**: один статический бинарник для
`aarch64` или `mipsel`, встроенный Web UI и никаких зависимостей кроме Entware.
Роутер сам отправляет SADP-запрос в LAN и показывает найденные регистраторы,
камеры и домофоны.

![SADP Router Web UI](../docs/screenshot.png)

*Демонстрационный скриншот: три тестовых устройства, открыт диалог сброса по
контрольным вопросам.*

> Поиск и настройка: смена IP/маски/шлюза/DHCP, активация нового устройства,
> сброс пароля по коду или контрольным вопросам. Операции записи выполняются
> только после явного подтверждения в UI. Это не продукт Hikvision.

## Что умеет

- SADP-запрос в multicast `239.255.255.250:37020` и broadcast в каждый LAN-сегмент.
- Отправка с source port `37020`; при занятом порте — автоматический fallback на
  временный порт (ответы всё равно приходят на source).
- Разбор ответов `<ProbeMatch>` и `<Probe>`: IP, MAC, модель, серийный номер,
  прошивка, DSP, порты HTTP/SDK, шлюз, маска, DHCP, статус активации, каналы.
- Несколько повторов запроса, объединение дублей по MAC, учёт интерфейса,
  через который пришёл ответ.
- Русский Web UI: таблица, фильтрация глазами по бейджам «видеорегистратор /
  домофон / устройство», раскрытие всех полей ответа, экспорт CSV/JSON.
- Настройка устройства из UI: сеть (IPv4/IPv6, DHCP, HTTP/SDK-порты),
  активация, сброс пароля по коду, чтение контрольных вопросов и сброс по трём
  вопросам. Для активации и сброса используется тот же RSA/AES-обмен, что в
  оригинальном SADP; для `update` — digest и `bSalt`-схема.
- Все операции записи требуют подтверждения `confirm: "CONFIRM"` и нужных
  секретов (пароль устройства, код сброса или ответы); они не сохраняются.
  Во время команды скан блокируется.
- Web UI встроен в бинарник; внешние CDN, шрифты и JS не используются.
- Авторизация учётными записями Keenetic CLI/Web Panel: `-auth router`.
  Пароль проверяется локальным NDM `/auth` и не сохраняется; подходит любой
  пользователь с тегом `http`. Есть статический fallback `-auth user:pass`.
- Работает на роутере с несколькими интерфейсами; по умолчанию сканируются
  **все** up-интерфейсы с IPv4, включая публичные адреса, VPN и дополнительные
  alias. `-private-only` оставляет только RFC1918 и `192.0.0.0/24`.
- Сканируются все IPv4-адреса каждого интерфейса, а не только первый.
- `-auto-alias` временно добавляет `192.0.0.1/24` на private LAN, чтобы найти
  сброшенный Hikvision на заводском `192.0.0.64` без ручного alias. В пакете
  включён по умолчанию.

## Готовые файлы

Все файлы лежат в [`../dist`](../dist) (сборка версии `0.4.0`):

| Файл | Что это |
|---|---|
| `sadp-web-linux-arm64` | статический ELF для `aarch64`, ~6.1 МБ |
| `sadp-web-linux-mipsle` | статический ELF MIPS32 little-endian (softfloat), ~6.9 МБ |
| `sadp-web_0.4.0_aarch64-3.10.ipk` | пакет для Entware `aarch64-3.10` |
| `sadp-web_0.4.0_mipsel-3.4.ipk` | пакет для Entware `mipsel-3.4` |
| `sadp-web_0.4.0_mipselsf-3.4.ipk` | тот же softfloat-бинарник для `mipselsf-3.4` |
| `sadp-web-entware-0.4.0.tar.gz` | установка без opkg: оба бинарника + `install.sh` |
| `sadp-web-0.4.0-src.tar.gz` | исходники и документация |
| `SHA256SUMS` | контрольные суммы |

Почему два mipsel-пакета: один и тот же softfloat-бинарник подходит и для
`mipsel-3.4`, и для `mipselsf-3.4`; opkg проверяет поле `Architecture`, поэтому
сделаны оба варианта.

## Установка на Keenetic

### 1. Определить архитектуру

По SSH на роутере:

```sh
uname -m
opkg print-architecture | grep -E 'aarch64|mipsel'
```

- `aarch64` → `sadp-web_0.4.0_aarch64-3.10.ipk`
- `mipsel` → `mipsel-3.4` или `mipselsf-3.4` (смотрите вывод `opkg`)

### 2. Установить через opkg

Скопируйте нужный `.ipk` на роутер, например в `/tmp`:

```sh
opkg install /tmp/sadp-web_0.4.0_aarch64-3.10.ipk
/opt/etc/init.d/S99sadp-web start
```

Проверить:

```sh
/opt/etc/init.d/S99sadp-web status
# пакет по умолчанию включает -auth router, поэтому healthz тоже закрыт:
curl -u admin http://127.0.0.1:8088/healthz
```

`curl` спросит пароль пользователя Keenetic. Если авторизация не нужна,
уберите `-auth router` из `/opt/etc/sadp-web.conf`.

Откройте в браузере:

```
http://<LAN-IP-роутера>:8088/
```

Например, `http://192.168.1.1:8088/`.

### 3. Установка без opkg (tar.gz)

```sh
mkdir -p /tmp/sadp-web
tar -xzf sadp-web-entware-0.4.0.tar.gz -C /tmp/sadp-web --strip-components=1
cd /tmp/sadp-web
sh install.sh
```

`install.sh` сам выберет aarch64/mipsel по `uname -m`, положит бинарник в
`/opt/bin/sadp-web`, init-скрипт в `/opt/etc/init.d/S99sadp-web`, конфиг в
`/opt/etc/sadp-web.conf` и запустит сервис. Удаление:

```sh
sh install.sh remove
```

### Если Web UI не открывается с LAN

Проверьте, что сервис слушает `0.0.0.0:8088`, а не только `127.0.0.1`:

```sh
netstat -lntp | grep 8088
```

На Keenetic доступ из LAN к порту роутера обычно разрешён. Если используется
жёсткий firewall, разрешите TCP `8088` только для LAN-интерфейса. Наружу порт
публиковать не нужно.

## Настройка

Параметры задаются в `/opt/etc/sadp-web.conf`:

```sh
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -scan-seconds 6"
```

После изменения:

```sh
/opt/etc/init.d/S99sadp-web restart
```

Флаги:

| Флаг | По умолчанию | Назначение |
|---|---|---|
| `-listen` | `0.0.0.0:8088` | адрес/порт Web UI |
| `-scan-seconds` | `6` | длительность скана по умолчанию, 1..30 |
| `-iface` | все up-интерфейсы | имена интерфейсов через запятую, например `br0` |
| `-private-only` | выкл. | только RFC1918 и заводская `192.0.0.0/24` |
| `-all-interfaces` | вкл. | устар. совместимость; `-all-interfaces=false` = `-private-only` |
| `-auto-alias` | выкл. | временный `192.0.0.1/24` на private LAN (в пакете вкл.) |
| `-auth` | выкл. | `router` — пользователи Keenetic CLI; или `user:password` |
| `-auth-url` | `http://127.0.0.1/auth` | локальный NDM `/auth` для `-auth router` |
| `-debug` | выкл. | писать в лог отброшенные UDP-пакеты (до 16) |
| `-target` | — | отладка: отправлять в `host:port` вместо LAN |

Примеры:

```sh
# только br0, без WAN/VPN
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -scan-seconds 8 -iface br0"

# только RFC1918 (не трогать WAN)
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -private-only"

# авторизация пользователями Keenetic CLI/Web Panel + авто-alias
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -auth router -auto-alias"

# или один статический пароль
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -auth admin:change-me"

# диагностика: видеть, что приходит на 37020
SADP_WEB_ARGS="-listen 0.0.0.0:8088 -debug"
```

Пароль Basic Auth передаётся по HTTP без TLS, поэтому это защита от случайного
доступа в LAN, а не от прослушивания сети. Не выставляйте порт в интернет.

## Web UI и API

- `GET /` — страница.
- `GET /healthz` — `ok` (при `-auth router` тоже требует Basic Auth).
- `GET /api/devices` — текущее состояние, устройства, интерфейсы, статистика.
- `POST /api/scan` — запуск скана; тело `{"seconds":6}` необязательно.
  Повторный запуск во время скана возвращает `409`.
- `GET /api/export.csv` — CSV.
- `GET /api/export.json` — JSON.
- `POST /api/device/action` — одна операция для одного или нескольких MAC.
  Тело: `{"action":"update|activate|reset|reset-questions|questions","mac":"...",
  "password":"...","confirm":"CONFIRM", ...}`. Для `update` — объект `update`
  (`ip`, `mask`, `gateway`, `dhcp`, `command_port`, `http_port`,
  `sdk_over_tls_port`, `ipv6`, `ipv6_gateway`, `ipv6_mask_len`); для `reset` —
  `code`; для `reset-questions` — `new_password` и три пары
  `questions:[{"id":16,"answer":"..."}, ...]`. `questions` — только чтение,
  подтверждение не требуется. Ответ содержит массив `results` с `ok`, `status`,
  `error` и исходным XML.

Страница сама запускает скан при открытии и опрашивает состояние раз в 650 мс.
Кнопка «Найти устройства» запускает новый скан с выбранной длительностью.

## Сборка

Нужен Go 1.23+ (кросс-компиляция без CGO):

```sh
cd sadp-web
go test ./...
make packages
```

Или вручную:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags '-s -w -X main.version=0.4.0' \
  -o ../dist/sadp-web-linux-arm64 .

CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -trimpath -ldflags '-s -w -X main.version=0.4.0' \
  -o ../dist/sadp-web-linux-mipsle .
```

`GOMIPS=softfloat` обязателен для совместимости с mipsel-роутерами без FPU.
Go 1.23 требует Linux kernel не ниже 3.2; актуальные Keenetic/Entware подходят.

## Проверка

- `go test ./...` — парсер `ProbeMatch`/`Probe`, формат запроса, UUID, фильтр
  собственного запроса, реальный UDP-обмен с mock-ответчиком, защита от
  повторного запуска.
- `go vet ./...` — чисто.
- Ручной скан в тестовой LAN: обнаружены два устройства Hikvision
  (`DS-KV6113-WPE1(C)` и `DS-KH6320-WTE1`) по ответам `<ProbeMatch>`;
  статистика `tx=15, rx=9, parsed=9`, после дедупликации — 2 устройства.
- Проверены HTTP API, Basic Auth (401/401/200), `409` при повторном скане,
  экспорт CSV.
- На реальном `DS-KH6320-WTE1` проверены `getsecurityquestion` (`Result=success`,
  список ID вопросов) и `update` с неверным паролем (`Result=PasswordError`):
  это подтверждает транспорт команд, XML и digest-схему без изменения настроек.
- `mipsle`/`arm64` собраны статически; в `go version -m` подтверждены
  `CGO_ENABLED=0`, `GOARCH`, `GOMIPS=softfloat`.
- Оба кросс-бинарника запущены под `qemu-user-static`: `-version`, `/healthz`
  и реальный SADP-скан работают; mipsle-бинарник также нашёл оба устройства
  в тестовой LAN. Это проверяет не только компиляцию, но и сетевой путь
  Go-рантайма на MIPS.

## Ограничения

- Только IPv4. IPv6-поля из ответа показываются, но IPv6-скан не выполняется.
- SADP — это L2/multicast-обнаружение, а не сканирование всего интернета.
  Сканируются все IPv4-адреса и broadcast-домены интерфейсов роутера; адреса
  за пределами подключённых сегментов требуют маршрута/alias. `4 294 967 296`
  адресов перебором не проверяются.
- Заводская `192.0.0.0/24` включена в `-private-only` намеренно: после сброса
  Hikvision уходит на `192.0.0.64`. `-auto-alias` добавляет адрес в этой
  подсети на время скана, если его ещё нет.
- Поддерживаются XML-ответы `ProbeMatch`/`Probe`. Legacy-бинарные SADP v1
  уведомления не разбираются; для типового поиска DVR/камер этого достаточно.
- Реализованы `update`, `activate`, `reset` по коду, `reset-questions` и
  `getsecurityquestion`. Остальные команды оригинального SADP (`SetMailBox`,
  `SetHCPlatform`, `EHomeEnable`, `GUIDReset`, `MailReset`, `lamp`, `selfCheck`,
  `diskLocate`, `ezvizUnbind`, обновление прошивки) пока не выведены в UI.
- Сброс по контрольным вопросам требует три ID и ответа; ID берутся из
  результата `questions`. Устройство принимает только три ответа.
- Пароль устройства ограничен 16 символами на wire-уровне SADP; более длинные
  пароли эта утилита не поддерживает (как и оригинальный XML-протокол).
- Max 30 секунд на скан; одновременно выполняется только один скан.
- UI не использует WebSocket: короткий polling проще и надёжнее на роутере.
- `-auth router` проверяет логин и пароль через локальный NDM `/auth`; это те
  же учётные записи, что у CLI и Web Panel Keenetic. Пароль не пишется в лог и
  не хранится, в кэше только SHA-256 от пары логин/пароль на 2 минуты.
- HTTP Basic Auth без TLS защищает только от случайного доступа в LAN; для
  доступа извне используйте VPN, а не проброс порта.

## Как это устроено (кратко)

Windows-версия SADP 3.0.4.9 распакована из NSIS; протокол находится в
`Sadp.dll` (версия `4.2.6.20 Build20211015`). REA использована для инвентаря
PE: экспорт `SADP_SendInquiry`, импорт `WS2_32!sendto/recvfrom`, строки и
шаблоны. Подробный разбор с адресами и sha256 — в
[`REVERSING.md`](REVERSING.md).

Кратко:

- запрос — обычный XML без бинарного заголовка:
  `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>GUID</Uuid><Types>inquiry</Types></Probe>`;
- UUID — 36-символьный GUID, формат `%08X-%04X-%04X-%02X%02X-%02X...`;
- адрес — `239.255.255.250:37020`, плюс directed broadcast;
- реальные устройства отвечают XML с корнем `<ProbeMatch>`.

## Лицензия

MIT, см. [`../LICENSE`](../LICENSE). Код написан с нуля; бинарники SADP
Hikvision в поставку не входят.
