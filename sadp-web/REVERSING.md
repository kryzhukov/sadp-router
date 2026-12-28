# Разбор SADP 3.0.4.9 и подтверждение протокола

Цель — не скопировать UI, а выяснить сетевой обмен, необходимый для поиска
устройств, и сделать маленький аналог для Entware, включая операции записи.

## Что анализировалось

- Исходный установщик: `SADPTool_3.0.4.9.exe`
  - SHA-256: `08231b9bbc770a86c4acb38997568085a5538ed335e066ba08fd1eb0c841b58d`
  - NSIS 3, PE32 GUI, внутри `Tools.zip`.
- Рабочий бинарник: `SADPTool.exe`
  - SHA-256: `dfcdec8c31bdcfbb217befad10d86acfd61767a14a91ff414ddbbf0172408cc2`
- Основная логика протокола: `Sadp.dll`
  - SHA-256: `48d11a7d893795833736c12f192cd34eb0059d5a43a40b10ba8f46b576ab693d`
  - версия: `The sadp version is 4.2.6.20 Build20211015`
  - экспорт `SADP_SendInquiry` по адресу `0x1002a7b0`
  - 38 экспортов, 209 импортов; PE32, образ загружается по `0x10000000`.

Mac-пакет `SADPTool.pkg.zip` не понадобился: сетевая логика в Windows-версии
вынесена в отдельную `Sadp.dll`, а на Linux-хосте доступен статический
PE-разбор. Mac-вариант ожидаемо повторяет тот же XML-протокол.

## REA

REA использована для инвентаря и статического PE-разбора:

```sh
rea inspect-native-exports work/tools_zip/Sadp.dll --format json
rea inspect-pe-imports work/tools_zip/Sadp.dll --format json
rea inspect-pe-imports work/tools_zip/SADPTool.exe --format json
```

Полный разбор инструкций в этой среде выполнялся внешним дизассемблером, но
все ключевые адреса и строки ниже сверены с PE-секциями и импортами REA.
Подтверждённые REA факты:

- `SADP_SendInquiry` присутствует в таблице экспортов `Sadp.dll`;
- `Sadp.dll` импортирует `WS2_32!sendto`, `WS2_32!recvfrom`, `WS2_32!bind`,
  `WS2_32!setsockopt`, `RPCRT4!UuidCreate`;
- строки протокола находятся в `.rdata` (в частности, шаблон запроса
  `0x10138d20`, multicast-адрес `0x101385cc`);
- экспортный каталог и таблица импортов читаются полностью (coverage: complete).

Полные JSON-выводы REA лежат в рабочей папке `work/rea_sadp_*.json` и не
входят в поставку.

## Запрос

### Точка входа

`SADP_SendInquiry` (`0x1002a7b0`) вызывает внутреннюю
`CIsDiscovery::SendInquiryPacket` (`0x10036730`). В этой функции:

- `0x1003673e` — очистка буфера XML;
- `0x10036760` — очистка буфера UUID (0x28 байт);
- `0x10036777` — вызов генератора UUID (`0x10026d00`);
- `0x10036780` — `push 0x10138d20` — адрес шаблона:

```xml
<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><Types>inquiry</Types></Probe>
```

- `0x10036791` — `sprintf` в буфер;
- `0x100367a3` — вызов `CIsDiscovery::SendData` (`0x1003ab80`).

### Отправка

`CIsDiscovery::SendData` (`0x1003ab80`) передаёт **сырой XML** и его длину в
`0x1000af40`. Последняя функция — обёртка над `WS2_32!sendto`: она проверяет
`sa_family`, выбирает длину sockaddr 0x10 для IPv4 или 0x1c для IPv6 и
вызывает `sendto(socket, buffer, length, 0, destination, addrlen)`.

Важно: в буфер не добавляется бинарный заголовок, контрольная сумма или
длина. `ws2_32!sendto` получает ровно строку XML.

### Адрес и порт

В конструкторе сервиса (`0x1002cdb0`):

- `0x1002cdfe`: `push 0x909c` → `37020`;
- `0x1002ce03`: `push 0x101385cc` → строка `239.255.255.250`;
- `0x1002ce08`: `push 2` → `AF_INET`;
- `0x1002ce0a`: заполнение `sockaddr_in`.

Отсюда multicast-назначение: **`239.255.255.250:37020`**.

Дополнительно SADP-клиент рассылает это же XML в broadcast каждого адаптера.
В нашей реализации используются:

- multicast `239.255.255.250:37020` с `IP_MULTICAST_IF` на каждый интерфейс;
- directed broadcast каждого IPv4-интерфейса;
- `255.255.255.255:37020` как запасной вариант.

### UUID

`0x10026d00`:

- `0x10026d4b` вызывает `0x10007630`, который является обёрткой над
  `RPCRT4!UuidCreate`;
- `0x10026d58` вызывает `0x10007650`, который форматирует 16 байт GUID;
- формат в `.data` по адресу `0x1017e604`:

```
%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X
```

То есть 36 символов, верхний регистр, стандартные дефисы. Мы генерируем
UUID v4 и приводим к тому же виду.

## Ответ

Живые устройства в тестовой LAN ответили не `<Probe>`, а **`<ProbeMatch>`**:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<ProbeMatch>
  <Uuid>...</Uuid>
  <Types>inquiry</Types>
  <DeviceType>57944</DeviceType>
  <DeviceDescription>DS-KV6113-WPE1(C)</DeviceDescription>
  <DeviceSN>...</DeviceSN>
  <MAC>bc-9b-5e-23-70-9b</MAC>
  <IPv4Address>192.168.1.44</IPv4Address>
  <IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>
  <IPv4Gateway>192.168.1.1</IPv4Gateway>
  <CommandPort>8000</CommandPort>
  <HttpPort>80</HttpPort>
  <DHCP>false</DHCP>
  <Activated>true</Activated>
  <SoftwareVersion>V2.2.55build 220816</SoftwareVersion>
  ...
</ProbeMatch>
```

Поэтому парсер принимает оба корня: `ProbeMatch` и `Probe`. Это важно:
первая версия нашего парсера принимала только `Probe` и не показывала
реальные устройства, пока корень не был исправлен по живому ответу.

Строковые имена полей в `Sadp.dll` (`.rdata` рядом с `0x10138834`) включают:

```
DeviceType, DeviceDescription, DeviceSN, CommandPort, HttpPort,
IPv4Address, IPv4SubnetMask, IPv4Gateway, IPv6Address, IPv6Gateway,
IPv6MaskLen, AnalogChannelNum, DigitalChannelNum, SoftwareVersion,
DSPVersion, BootTime, OEMCode, OEMInfo, Encrypted-поля,
Activated, PasswordResetAbility, SupportGUID, SupportSecurityQuestion,
SupportHCPlatform, HCPlatformEnable, SupportBind, SupportRestoreInactive,
DHCPAbility, SDKOverTLSServerStatus, SDKOverTLSPort, supportIPv6,
supportModifyIPv6, WifiMAC, SupportEzvizUnbind, ...
```

Наш парсер не привязан к фиксированной структуре: он складывает все
дочерние элементы `<ProbeMatch>`/`<Probe>` в `map[string]string` и
нормализует основные поля. Поэтому новые прошивки с дополнительными тегами
не ломают отображение.

## Наблюдение за реальным обменом

Во время скана в LAN Linux-хоста:

- отправлено 15 UDP-запросов (5 назначений × 3 повтора);
- получено 9 XML-ответов от двух устройств;
- после разбора и дедупликации по MAC осталось 2 устройства;
- ответы пришли с source port `37020`, как и ожидалось.

Это подтверждает и запрос, и формат ответа, и выбор порта. Для проверки без
реальных устройств в репозитории есть UDP mock-тест
`TestScanTarget` (`internal/sadp/scanner_test.go`).

## Операции записи

В версии 0.5.0 добавлены команды, которые оригинальный SADP выполняет поверх
того же UDP 37020. Все шаблоны и криптография сверены с `Sadp.dll`
(`CIsDiscovery::SendUpdatePacket`, `EncryptPWByRandomStr`,
`EncryptAnswerByRandomStr`, `SendSecQustionResetPWPacket`).

### `update` — сеть

```xml
<Probe><Uuid>…</Uuid><Types>update</Types><PWErrorParse>true</PWErrorParse>
<MAC>…</MAC><Password>…</Password><IPv4Address>…</IPv4Address>
<CommandPort>8000</CommandPort><IPv4SubnetMask>…</IPv4SubnetMask>
<IPv4Gateway>…</IPv4Gateway><IPv6Address>…</IPv6Address>
<IPv6Gateway>…</IPv6Gateway><IPv6MaskLen>0</IPv6MaskLen>
<DHCP>false</DHCP><HttpPort>80</HttpPort></Probe>
```

Пароль:

- без `Salt` — `Base64(MD5(password))`;
- с `Salt` — `MD5(hex(SHA256(login + salt + password)))`;
- с `Salt` и `Salt2` — `MD5(hex(SHA256(login + salt2 + digest)))`.

Для salted-устройств поле имеет вид
`<Password bSalt="true">`, а plaintext 64 байта: 16-байтный digest, символ
`;`, 36-байтный UUID операции и нули; AES-128-ECB с ключом digest, затем
Base64. Это подтверждено декомпиляцией `SendUpdatePacket` и живым ответом
`PasswordError` на неверный пароль.

### `activate` — активация

1. Клиент генерирует RSA-1024 и отправляет Base64 DER **public key** в
   `exchangecode`.
2. Устройство возвращает `Result=success` и `Code` — 128-байтный RSA
   ciphertext.
3. Клиент делает `RSA_private_decrypt` с PKCS#1 padding, получает 64 байта
   случайных данных.
4. AES-128-ECB: ключ — первые 16 байт, plaintext — первые 16 байт случайных
   данных + пароль (до 16 байт), результат 32 байта, Base64.
5. `activate` отправляет `<Password>` и ждёт `Result=success`.

### `getsecurityquestion` и `AnswerReset`

`getsecurityquestion` возвращает `<QuestionList>` с ID вопросов. Сброс
принимает **ровно три** вопроса:

```xml
<Probe><Uuid>…</Uuid><MAC>…</MAC><Types>AnswerReset</Types>
<QuestionList><Question><ID>16</ID><Answer>…</Answer><mark>true</mark></Question>…
</QuestionList><Password>…</Password></Probe>
```

Из того же `exchangecode` берутся 64 случайных байта. Новый пароль шифруется
как в `activate`; каждый ответ — AES-128-ECB с ключом `random[:16]`, затем
Base64. Функции `EncryptAnswerByRandomStr` и `SendSecQustionResetPWPacket`
показывают отдельные 16-байтные блоки и отсутствие CBC/IV.

### `lamp` — подсветка/идентификация

`SADP_SendLamp(mac, cmd)` принимает только `0`/`1`; `FUN_10036820` собирает:

```xml
<Probe><Uuid>…</Uuid><Types>lamp</Types><MAC>…</MAC>
<Action>open</Action></Probe>
```

`cmd=1` → `open`, `cmd=0` → `close`. Пароль не нужен. На домофонах
`DS-KV6113/DS-KH6320` ответа за 5 секунд не было; команда отправляется, но
устройство молчит — вероятно, LED есть только у камер.

### `reset` с новым паролем

`CIsDiscovery::SendResetPWPacket` поддерживает два режима. Если новый пароль
не задан, отправляется только `<Code>`. Если задан, клиент снова делает
`exchangecode`, расшифровывает 64 случайных байта и кладёт в
`<Password>` значение `EncryptPWByRandomStr(newPassword)`; `<Code>` остаётся
кодом сброса. Это реализовано как `reset` + `new_password` в Web UI и CLI.

### Обновление прошивки

`Sadp.dll` не содержит загрузчика прошивки: `SADPTool.exe` использует
`Upgrade.dll` (облачный `Upgrade.xml`). Для локального `digicap.dav` выбран
штатный Hikvision ISAPI:

```
GET  /ISAPI/System/updateFirmware   → 401 Digest challenge
PUT  /ISAPI/System/updateFirmware   → тело digicap.dav
Authorization: Digest username=…, realm=…, nonce=…, uri=…, response=…
```

### Смена пароля

Оригинальный `SADP_SendSetUserPasswd` использует отдельный raw/pcap-путь,
который не удалось подтвердить на живом устройстве. Для совместимости с
текущими Hikvision добавлена смена пароля по штатному ISAPI:

```
PUT /ISAPI/Security/users/1
Authorization: Digest username=admin, ... (старый пароль)
<User version="2.0"><id>1</id><userName>admin</userName><password>NEW</password></User>
```

Успех — HTTP 200 и `<statusCode>1</statusCode>`; неверный старый пароль —
HTTP 401. Пароль в URL не попадает, в лог не пишется.

Реализован RFC 2617 `qop=auth` (MD5), потоковая отправка файла и разбор
`<statusCode>`. На реальном `DS-N308/2P` проверено, что endpoint отвечает
`401` и принимает Digest-заголовок; полная загрузка не выполнялась без
пароля устройства.

### Что осталось неподтверждённым

- `SetMailBox`, `SetHCPlatform`, `SetVerificationCode`, `EHomeEnable`,
  `GUIDReset`, `MailReset`, `selfCheck`, `diskLocate`, `ezvizUnbind`,
  `restoreInactive` не выведены в UI. Для части из них в `Sadp.dll` есть
  шаблоны и тот же RSA/AES-обмен, но end-to-end на живом устройстве они не
  проверялись.
- Старый DVR `DS-N308/2P` принимает `update`/`questions` только с адреса
  `192.0.0.1`, на который он ответил на inquiry. Сканер запоминает локальный
  адрес (`SeenFrom`) и на время команды возвращает alias; после этого DVR
  отвечает `success`/`PasswordError` как обычное устройство. Discovery без
  alias этот DVR игнорировал.
- Legacy-бинарные SADP v1 multicast-уведомления (`CPacketAnalyzer::ParsePacket`,
  контрольная сумма `v1.0`) не поддерживаются; поиск идёт по XML
  inquiry/ProbeMatch.
- IPv6-транспорт не реализован; IPv6-поля только отображаются и передаются в
  `update` как параметры.

## Авторизация Keenetic (NDM `/auth`)

Web Panel роутера и CLI используют один и тот же NDM-аутентификатор. Для
`-auth router` SADP Router не читает пароли из файлов, а проверяет их через
локальный `http://127.0.0.1/auth`:

1. `GET /auth` возвращает `401` и заголовки
   `WWW-Authenticate: x-ndw2-interactive realm="..." challenge="..."`,
   `X-NDM-Realm`, `X-NDM-Challenge` и session-cookie.
2. Клиент считает
   `md5hex = MD5(login + ":" + realm + ":" + password)` и
   `proof = SHA-256(challenge + md5hex)`.
3. `POST /auth` с JSON `{"login":...,"password":proof}` и session-cookie
   возвращает `200` при верном пароле.

Пароль в открытом виде не передаётся и не сохраняется; в кэше процесса —
только SHA-256 от логина и пароля на две минуты. Подходит любой пользователь
NDM с тегом `http`, то есть те же учётные записи, что у CLI/Web Panel.

В версии 0.5.1 Web UI не использует браузерный Basic Auth для `-auth router`.
Страница и `/api/login` открыты, после успешной проверки сервер ставит
`HttpOnly` cookie `sadp_session` со случайным 32-байтным токеном на 12 часов.
Пароль в cookie не попадает. `root` SSH-пользователь не является NDM-пользователем
Web Panel и не подходит для этого входа.
