# SADP Router — поиск Hikvision/HiLook из Web UI на Entware Keenetic

Лёгкий аналог Windows-утилиты **SADP 3.0.4.9**: один статический бинарник для
`aarch64` или `mipsel`, встроенный Web UI и никаких зависимостей кроме Entware.
Роутер сам отправляет SADP-запрос в LAN и показывает найденные регистраторы,
камеры и домофоны.

![SADP Router Web UI](../docs/screenshot.png)

*Демонстрационный скриншот: три тестовых устройства, выбраны два для
пакетной операции, открыт диалог подсветки/идентификации.*

> Поиск и настройка: сеть, активация, сброс пароля, подсветка/идентификация,
> пакетные операции и загрузка прошивки через ISAPI. Операции записи выполняются
> только после явного подтверждения. Это не продукт Hikvision.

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
  активация, смена пароля через ISAPI, сброс пароля по коду (с новым паролем),
  чтение контрольных вопросов и сброс по трём вопросам. Для активации и сброса используется тот же
  RSA/AES-обмен, что в оригинальном SADP; для `update` — digest и `bSalt`-схема.
- Подсветка/идентификация (`lamp`): `Action>open|close`.
- Пакетные операции: выберите устройства чекбоксами и примените одну команду
  к нескольким MAC; API принимает `macs`.
- Обновление прошивки `digicap.dav` через Hikvision ISAPI
  (`PUT /ISAPI/System/updateFirmware`, HTTP Digest). Файл можно загрузить из
  Web UI или передать путь в CLI.
- Все операции записи требуют подтверждения `confirm: "CONFIRM"` и нужных
  секретов (пароль устройства, код сброса или ответы); они не сохраняются.
  Во время команды скан блокируется.
- Web UI встроен в бинарник; внешние CDN, шрифты и JS не используются.
- В подвале Web UI — автор **© Крыжуков Алексей** и ссылка на GitHub.
- Кнопка **«Проверить обновления»** запрашивает последний релиз GitHub и
  показывает только ссылку на него; скачивание и установка автоматически не
  выполняются. Проверка кэшируется на 30 минут, работает при наличии интернета
  у роутера и не мешает обнаружению устройств.
- Авторизация учётными записями Keenetic Web Panel/CLI: `-auth router`.
  Форма входа (демонстрационный скриншот):

  ![Форма входа в SADP Router](../docs/login.png)

  Вход — форма в самом Web UI, без браузерного Basic Auth. NDM `/auth`
  проверяет логин и пароль; подходит пользователь с тегом `http` (обычно
  `admin` из Web Panel). Пароль не сохраняется, сессия — случайный токен в
  cookie на 12 часов. Если пароль root SSH не подходит — это ожидаемо, root
  не является пользователем Web Panel. Есть статический fallback
  `-auth user:pass`; он тоже показывается формой в Web UI, а не браузерным
  Basic Auth. Сервер не отправляет `WWW-Authenticate` ни для страницы, ни для
  favicon, поэтому нативный диалог браузера появиться не должен.

  NDM 5.2 на разных моделях использует **NDW4** (Argon2id + HMAC-SHA3-512,
  Titan SE) или **NDW2** (SHA-256 proof, Giga); SADP Router поддерживает оба и
  выбирает протокол по ответу `/auth`. Если loopback `127.0.0.1/auth` закрыт
  сообщением `403 insufficient security level`, запрос повторяется по
  LAN-адресу, с которого открыта форма (`http://<router>/auth`), — именно так
  к NDM обращается браузер Web Panel.

  Если форма пишет «неверный логин или пароль», сначала проверьте эти же
  логин/пароль на `http://<роутер>/` (Web Panel). Нужен пользователь с тегом
  `http`; логин `root` и его SSH-пароль не подходят. После обновления закройте
  старую вкладку и откройте `http://<роутер>:8088/` заново.
- Работает на роутере с несколькими интерфейсами; по умолчанию сканируются
  **все** up-интерфейсы с IPv4, включая публичные адреса, VPN и дополнительные
  alias. Если один и тот же IPv4 есть на LAN и на VPN-интерфейсе (частый случай
  SSTP/PPTP peer), multicast привязывается к конкретному интерфейсу по
  `SO_BINDTODEVICE` и `IP_MULTICAST_IF` с ifindex, иначе SADP-запрос уходил в VPN. `-private-only` оставляет только RFC1918 и `192.0.0.0/24`.
- Сканируются все IPv4-адреса каждого интерфейса, а не только первый.
- `-auto-alias` временно добавляет `192.0.0.1/24` на private LAN, чтобы найти
  сброшенный Hikvision на заводском `192.0.0.64`. Адрес остаётся на время
  команды, если устройство ответило именно на него: некоторые DVR принимают
  SADP-команды только с того IP, с которого пришёл inquiry. В пакете включён по
  умолчанию.

## Готовые файлы

Все файлы лежат в [`../dist`](../dist) (сборка версии `0.6.0`):

| Файл | Что это |
|---|---|
| `sadp-web-linux-arm64` | статический ELF для `aarch64`, ~6.1 МБ |
| `sadp-web-linux-mipsle` | статический ELF MIPS32 little-endian (softfloat), ~6.9 МБ |
| `sadp-web_0.6.0_aarch64-3.10.ipk` | пакет для Entware `aarch64-3.10` |
| `sadp-web_0.6.0_mipsel-3.4.ipk` | пакет для Entware `mipsel-3.4` |
| `sadp-web_0.6.0_mipselsf-3.4.ipk` | тот же softfloat-бинарник для `mipselsf-3.4` |
| `sadp-web-entware-0.6.0.tar.gz` | установка без opkg: оба бинарника + `install.sh` |
| `sadp-web-0.6.0-src.tar.gz` | исходники и документация |
| `sadp-web-aarch64.ipk` | стабильное имя для `install.sh` (та же сборка aarch64) |
| `sadp-web-mipsel.ipk` | стабильное имя для `install.sh` (mipsel) |
| `sadp-web-mipselsf.ipk` | стабильное имя для `install.sh` (mipselsf) |
| `install.sh` | сетевой установщик: архитектура + скачивание + opkg |
| `SHA256SUMS` | контрольные суммы |

Почему два mipsel-пакета: один и тот же softfloat-бинарник подходит и для
`mipsel-3.4`, и для `mipselsf-3.4`; opkg проверяет поле `Architecture`, поэтому
сделаны оба варианта.

## Установка на Keenetic

### 1. Одна команда на роутере

По SSH на Keenetic (Entware уже установлен) — **вся установка одной строкой**:

```sh
opkg update && opkg install curl && curl -fsSL https://github.com/kryzhukov/sadp-router/releases/latest/download/install.sh | sh
```

`install.sh` лежит в GitHub и сам определяет архитектуру: `aarch64-3.10`,
`mipsel-3.4` или `mipselsf-3.4`.

Скрипт сам:

- читает архитектуру из `opkg print-architecture`;
- выбирает `aarch64-3.10`, `mipsel-3.4` или `mipselsf-3.4`;
- скачивает нужный `.ipk` из последнего GitHub-релиза;
- ставит его через `opkg`, сохраняя `/opt/etc/sadp-web.conf`;
- запускает `S99sadp-web` и печатает адрес Web UI.

Если не хочется запускать скачанный код сразу:

```sh
curl -fsSL https://github.com/kryzhukov/sadp-router/releases/latest/download/install.sh -o /tmp/install-sadp.sh
sh /tmp/install-sadp.sh
```

Проверка без установки:

```sh
sh /tmp/install-sadp.sh --dry-run
```

Удаление (конфиг сохраняется):

```sh
sh /tmp/install-sadp.sh --uninstall
```

`curl | sh` — это доверие к содержимому скрипта по HTTPS; для аудита
используйте второй вариант с сохранением файла.

### 2. Установка вручную

Если нужен конкретный пакет или на роутере нет интернета, скопируйте `.ipk`
на роутер и поставьте:

```sh
opkg install /tmp/sadp-web_0.6.0_aarch64-3.10.ipk
/opt/etc/init.d/S99sadp-web start
```

Архитектура определяется так:

```sh
opkg print-architecture | grep -E 'aarch64|mipsel'
```

- `aarch64-3.10` → `sadp-web_0.6.0_aarch64-3.10.ipk`
- `mipsel-3.4` → `sadp-web_0.6.0_mipsel-3.4.ipk`
- `mipselsf-3.4` → `sadp-web_0.6.0_mipselsf-3.4.ipk`

Проверить:

```sh
/opt/bin/sadp-web -version
/opt/etc/init.d/S99sadp-web status
curl http://127.0.0.1:8088/healthz
```

Откройте:

```
http://<LAN-IP-роутера>:8088/
```

### 3. Установка без opkg (tar.gz)

```sh
mkdir -p /tmp/sadp-web
tar -xzf sadp-web-entware-0.6.0.tar.gz -C /tmp/sadp-web --strip-components=1
cd /tmp/sadp-web
sh install.sh
```

`install.sh` из tar выберет aarch64/mipsel по `uname -m`, положит бинарник в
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
| `-auth-url` | `http://127.0.0.1/auth` | NDM `/auth` для `-auth router`; при `403` повторяется по LAN-адресу формы |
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

Пароль статического входа и сессионная cookie передаются по HTTP без TLS,
поэтому это защита от случайного доступа в LAN, а не от прослушивания сети. Не выставляйте порт в интернет.

## Web UI и API

- `GET /` — страница.
- `GET /healthz` — `ok`; не требует входа и не содержит данных.
- `GET /api/auth` — режим входа (`router`, `static`, `none`).
- `POST /api/login` — вход: `{"login":"...","password":"..."}`; при успехе
  ставит cookie `sadp_session` (12 часов). `POST /api/logout` завершает сессию.
- `GET /api/devices` — текущее состояние, устройства, интерфейсы, статистика.
- `POST /api/scan` — запуск скана; тело `{"seconds":6}` необязательно.
  Повторный запуск во время скана возвращает `409`.
- `GET /api/export.csv` — CSV.
- `GET /api/export.json` — JSON.
- `GET /api/update` — проверка последнего релиза GitHub (`?refresh=1` — без
  кэша): `current`, `latest`, `url`, `available`, `error`. Ничего не
  скачивает и не устанавливает.
- `POST /api/device/action` — одна операция для одного или нескольких MAC.
  Тело: `{"action":"update|activate|password|reset|reset-questions|questions","mac":"...",
  "password":"...","confirm":"CONFIRM", ...}`. Для пакетной операции вместо
  `mac` передайте `macs:["...","..."]`. Для `update` — объект `update`
  (`ip`, `mask`, `gateway`, `dhcp`, `command_port`, `http_port`,
  `sdk_over_tls_port`, `ipv6`, `ipv6_gateway`, `ipv6_mask_len`); для `reset` —
  `code` и необязательный `new_password`; для `reset-questions` —
  `new_password` и три пары `questions:[{"id":16,"answer":"..."}, ...]`;
  для `password` — `password` (старый) и `new_password` (8–16 символов),
  только один MAC.
  `questions` и `lamp` — без подтверждения; `lamp` принимает `lamp_on`.
  Ответ содержит массив `results` с `ok`, `status`, `error` и исходным XML.
- `POST /api/device/upgrade` — `multipart/form-data`: `mac`, `password`,
  `username` (по умолчанию `admin`), `confirm=CONFIRM` и файл `firmware`.
  Файл ограничен 512 МиБ и удаляется после передачи.

Страница сама запускает скан при открытии и опрашивает состояние раз в 650 мс.
Кнопка «Найти устройства» запускает новый скан с выбранной длительностью.

## CLI без Web UI

Тот же бинарник умеет выполнить одну JSON-команду и выйти. Это удобно для
скриптов и проверки роутера по SSH:

```sh
# найти устройства
sadp-web -cli '{"action":"discover","seconds":6}' -iface br0

# прочитать контрольные вопросы
sadp-web -cli '{"action":"questions","mac":"BC:9B:5E:24:F6:E7","seconds":6}' -iface br0

# сменить пароль через ISAPI
sadp-web -cli '{"action":"password","mac":"MAC","password":"oldpass",
  "new_password":"newpass12","confirm":"CONFIRM"}' -iface br0

# подсветить устройство
sadp-web -cli '{"action":"lamp","mac":"BC:9B:5E:24:F6:E7","lamp_on":true}' -iface br0

# пакетно прочитать вопросы у двух устройств
sadp-web -cli '{"action":"questions","macs":["MAC1","MAC2"],"seconds":6}' -iface br0

# сменить сеть (обязательно confirm)
sadp-web -cli '{"action":"update","mac":"MAC","password":"pass","confirm":"CONFIRM",
  "update":{"ip":"192.168.1.64","mask":"255.255.255.0","gateway":"192.168.1.1",
  "dhcp":false,"command_port":8000,"http_port":80}}' -iface br0

# загрузить прошивку (файл уже на роутере)
sadp-web -cli '{"action":"upgrade","mac":"MAC","password":"pass",
  "file":"/tmp/digicap.dav","confirm":"CONFIRM"}' -iface br0
```

`discover` печатает снимок состояния; остальные команды — JSON с `ok`,
`status`/`error` и исходным XML. Для записи обязателен `confirm: "CONFIRM"`.
`upgrade` принимает только один MAC и абсолютный путь к файлу.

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
  go build -trimpath -ldflags '-s -w -X main.version=0.6.0' \
  -o ../dist/sadp-web-linux-arm64 .

CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -trimpath -ldflags '-s -w -X main.version=0.6.0' \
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
- Проверены HTTP API, форма входа (401/401/200), `409` при повторном скане,
  экспорт CSV.
- На Giga `192.168.3.1` найден реальный DVR `DS-N308/2P` (`192.168.3.75`) через
  Web UI после исправления выбора multicast-интерфейса; `questions` для него
  вернул `Result=success`.
- На Giga `192.168.3.1` проверен реальный вход NDM по NDW2: `POST /api/login`
  → `200`, `GET /api/devices` с сессионной cookie → `200`; на `GET /` нет
  `WWW-Authenticate`. Titan SE `192.168.1.1` использует NDW4.
- На реальном `DS-KH6320-WTE1` проверены `getsecurityquestion` (`Result=success`,
  список ID вопросов) и `update` с неверным паролем (`Result=PasswordError`):
  это подтверждает транспорт команд, XML и digest-схему без изменения настроек.
- На реальном DVR `DS-N308/2P` проверены обнаружение, поля `ProbeMatch`,
  `getsecurityquestion` (15 ID вопросов), `update` с неверным паролем
  (`PasswordError`) и HTTP Digest для прошивки: endpoint
  `/ISAPI/System/updateFirmware` отвечает `401`, то есть запрос доходит и
  заголовок Digest принимается устройством.
- CLI проверен на роутере: `discover`, `questions` и пакетный `questions`
  (`macs`) возвращают JSON; `upgrade` с неверным паролем даёт HTTP 401.
- Web UI проверен в headless Chromium: чекбоксы, кнопка «Пакетно (2)»,
  заголовок пакетного диалога, `lamp`-диалог без поля пароля/подтверждения.
- `mipsle`/`arm64` собраны статически; в `go version -m` подтверждены
  `CGO_ENABLED=0`, `GOARCH`, `GOMIPS=softfloat`.
- Оба кросс-бинарника запущены под `qemu-user-static`: `-version`, `/healthz`
  и реальный SADP-скан работают; mipsle-бинарник также нашёл оба устройства
  в тестовой LAN. Это проверяет не только компиляцию, но и сетевой путь
  Go-рантайма на MIPS.

## Ограничения

- Сканирование только IPv4. IPv6-поля из ответа показываются, а при обновлении
  сети текущие IPv6-адрес/шлюз/длина маски сохраняются, но IPv6-скан не
  выполняется.
- SADP — это L2/multicast-обнаружение, а не сканирование всего интернета.
  Сканируются все IPv4-адреса и broadcast-домены интерфейсов роутера; адреса
  за пределами подключённых сегментов требуют маршрута/alias. `4 294 967 296`
  адресов перебором не проверяются.
- Заводская `192.0.0.0/24` включена в `-private-only` намеренно: после сброса
  Hikvision уходит на `192.0.0.64`. `-auto-alias` добавляет адрес в этой
  подсети на время скана, если его ещё нет.
- Поддерживаются XML-ответы `ProbeMatch`/`Probe`. Legacy-бинарные SADP v1
  уведомления не разбираются; для типового поиска DVR/камер этого достаточно.
- Реализованы `update`, `activate`, смена пароля через ISAPI, `reset` по коду
  (с новым паролем), `reset-questions`, `getsecurityquestion`, `lamp`, пакетные
  операции и обновление прошивки через ISAPI.
- Сервисные команды `SetMailBox`, `SetHCPlatform`, `EHomeEnable`, `GUIDReset`,
  `MailReset`, `selfCheck`, `diskLocate`, `ezvizUnbind` пока не выведены: их
  wire-формат не проверен на живых устройствах. Это не влияет на поиск, сеть,
  активацию и сброс пароля.
- `lamp` на домофонах `DS-KV6113/DS-KH6320` не ответил за 5 секунд; команда
  реализована по декомпилированному `SADP_SendLamp`, но проверена только
  отправкой. На камерах с подсветкой должна работать.
- Старый DVR `DS-N308/2P` (V3.4.98) проверен: discovery, `questions` и
  `update` работают через `-auto-alias`; с неверным паролем устройство отвечает
  `PasswordError`. Реальное изменение IP не выполнялось без пароля DVR.
  Особенность: DVR принимает команды только с `192.0.0.1` — того адреса, на
  который ответил на inquiry; утилита теперь сохраняет этот адрес на время
  команды.
- Смена пароля через ISAPI проверена на реальном DVR до HTTP 401 с неверным
  старым паролем; успешная смена не выполнялась без пароля DVR.
- На реальном DVR `DS-N308/2P` успешно выполнен `update` с текущими
  параметрами (`192.168.3.75/24`, шлюз `192.168.3.1`, DHCP, порты 8000/80):
  устройство ответило `<Result>success</Result>`, осталось доступным по SADP и
  ISAPI. Это подтверждает полный путь записи, а не только разбор ошибки.
- При обновлении сети опущенные поля (IPv6, шлюз, порты) теперь берутся из
  текущего ответа устройства, а не затираются пустыми значениями.
- Смена пароля через ISAPI проверена успешным идемпотентным запросом
  (новый пароль равен текущему): DVR ответил `<statusCode>1</statusCode>` /
  `<statusString>OK</statusString>`; фактический пароль не изменялся.
  Заодно исправлено: успешный ISAPI-ответ теперь нормализуется в SADP-статус
  `success`, а не показывается как ошибка `device rejected the command: OK`.
- Обновление прошивки проверено до HTTP 401 на реальном DVR: Digest-заголовок
  и endpoint корректны, но полная загрузка требует пароля устройства и не
  выполнялась, чтобы не рисковать регистратором. Используйте только
  официальный `digicap.dav` и не отключайте питание.
- Пароль устройства ограничен 16 символами на wire-уровне SADP; более длинные
  пароли эта утилита не поддерживает (как и оригинальный XML-протокол).
- Сброс по контрольным вопросам требует три ID и ответа; ID берутся из
  результата `questions`. Устройство принимает только три ответа.
- Max 30 секунд на скан; одновременно выполняется только один скан.
- UI не использует WebSocket: короткий polling проще и надёжнее на роутере.
- `-auth router` проверяет логин и пароль через локальный NDM `/auth`; это те
  же учётные записи, что у CLI и Web Panel Keenetic. Пароль не пишется в лог и
  не хранится, в кэше только SHA-256 от пары логин/пароль на 2 минуты.
- Для `router`- и `static`-входа Web UI показывает форму, а не браузерный
  Basic Auth. Нужен пользователь Web Panel с тегом `http`; `root`/SSH-пароль
  NDM не принимает. Сессия — случайный токен, не пароль; cookie только для этого
  origin и HttpOnly.
- Вход по паролю без TLS защищает только от случайного доступа в LAN; для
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
