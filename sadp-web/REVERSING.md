# Разбор SADP 3.0.4.9 и подтверждение протокола

Цель — не скопировать UI, а выяснить сетевой обмен, необходимый для поиска
устройств, и сделать маленький read-only аналог для Entware.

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

## Что не делалось

- Не исследовались и не реализуются операции `update`, `activate`, сброс
  пароля, `reset`, `MailReset`, `SetHCPlatform`, `ezvizUnbind` и т. п.
- Не поддерживаются legacy-бинарные SADP v1 multicast-уведомления
  (`CPacketAnalyzer::ParsePacket`, контрольная сумма `v1.0`); поиск идёт по
  XML inquiry/ProbeMatch.
- IPv6-транспорт не реализован; IPv6-поля только отображаются.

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
