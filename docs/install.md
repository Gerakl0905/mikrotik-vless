# Установка, обновление, откат, удаление

## Требования

- RouterOS **7.x** (рекомендуется 7.20 и новее, проверено на 7.25) с пакетом `container` и включённым `device-mode container=yes`.
- Архитектура **arm64**, **arm** (v7) или **x86_64** (CHR) — скрипты выбирают образ сами.
- Свободное место: образ ~22 МБ (лёгкий) или ~50 МБ (полный), плюс распакованный контейнер: всего около 60 МБ (лёгкий) или 90 МБ (полный). Рекомендуется от 100 МБ свободно, установщик предупреждает, если меньше 70 МБ. Откат скачивает предыдущую версию заново, на роутере копии не хранится. На моделях с маленькой флешкой — USB-накопитель.
- Оперативная память: контейнер занимает около 25–40 МБ, свободно должно быть не меньше 64 МБ.
- Физический доступ к роутеру (один раз нажать reset для device-mode) и выход роутера в интернет к GitHub.
- Подписка VPN или ссылки серверов. Telegram-бот — по желанию.

## Установка

1. Пакет `container`: System → Packages → Check For Updates → `container` → Download & Install (роутер перезагрузится).
2. Разрешить контейнеры: `/system/device-mode/update container=yes` и в течение 5 минут **коротко** нажать reset (не удерживай: долгое нажатие сбрасывает роутер) или выключить-включить питание. На CHR кнопки нет: выключи и включи виртуальную машину (обычная перезагрузка из RouterOS не подтверждает).
3. Выполнить в терминале роутера:
   ```
   /tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/install.rsc"; /import install.rsc
   ```
   Адрес раздачи (`ZR_BASE`) — ветка `dist` этого репозитория: её собирает CI при выпуске версии (тег `vX.Y.Z`), там лежат скрипты, образы, `VERSION` и `SHA256SUMS`. Скрипт создаёт `zr-veth` (172.17.0.2, ULA `fd17:0:0:1::2`), таблицу `zr-tunnel`, блокирующий маршрут (fail closed), пользователя REST `zr` со случайным паролем (пускает только 172.17.0.2), правило фаервола для REST перед первым `drop` в `input`, включает `allow-remote-requests` в DNS (роутер отвечает на DNS устройствам сети), включает сервис `www` (HTTP) только для адреса контейнера 172.17.0.2 (если `www` уже был включён без ограничений по адресу — проверьте это сами и при желании закройте), скачивает образ и запускает контейнер. Адрес раздачи (`ZR_BASE`) обязан начинаться с `https://`.
4. Открыть `http://172.17.0.2:8080` с устройства в домашней сети, пройти мастер.

Если на роутере был V2rayMik, скрипт останавливает его, не удаляя (это откат), и использует его `veth-mik` и таблицу `mik-tunnel`.

## Если что-то не получилось

| Что видишь | Что делать |
|---|---|
| `failure: closing connection` или `couldn't resolve host` при скачивании | Нет интернета на роутере или раздача недоступна. Проверь `/ping 1.1.1.1`, потом `/tool fetch url="https://raw.githubusercontent.com" mode=https`. Проверь, что в браузере открывается `https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/VERSION`. |
| «Нет пакета container» | Шаг 1: установи пакет `container` и перезагрузи роутер. |
| «нужно включить device-mode container» | Шаг 2: `/system/device-mode/update container=yes` и **коротко** нажми reset (не удерживай) либо выключи-включи питание в течение 5 минут; на CHR — выключи и включи виртуальную машину. |
| «архитектура … не поддерживается» | Нужен arm64, arm (v7) или x86_64. Другие процессоры (например, mipsbe) не поддерживаются. |
| «Внимание: свободно всего … МБ» | Не хватает места. Удали ненужное в Files или подключи флешку, потом повтори команду (она безопасна для повторного запуска). |
| Страница `172.17.0.2:8080` не открывается | Подожди 1–2 минуты после «ГОТОВО» (контейнер распаковывается). Проверь `/container print`: статус должен быть `running`. Открывай страницу с устройства в домашней сети. |
| `fetch` пишет ошибку сертификата или `certificate … not valid yet` | У роутера сбито время. Проверь `/system clock print` и NTP (`/system ntp client print`), потом повтори команду. |
| Браузер сам открывает `https://172.17.0.2:8080` и пишет ошибку | Страница работает только по `http://`. Набери адрес целиком с `http://`. |
| Сайты открываются мимо VPN в браузере или на телефоне | В браузере отключи «Безопасный DNS»/DoH, на Android — «Частный DNS»: они обходят DNS роутера. |
| Установка остановилась посередине | Просто запусти команду из шага 3 ещё раз: скрипт безопасно повторяется. |

Подробный лог контейнера: `/log print where topics~"container"`.

## Обновление

- Со страницы: «Настройки» → «обновить сейчас» / «обновить ночью» / автообновление (по умолчанию выключено; если включить, время по умолчанию 04:00). Обновление запускает скрипт, скачанный из ветки `dist`, поэтому включайте автообновление, только если доверяете этому репозиторию (см. [SECURITY.md](../SECURITY.md)).
- Вручную: `/tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/update.rsc" dst-path=zr-update.rsc; /import zr-update.rsc`.

Через 5 минут после обновления роутер проверяет `/health` (рабочий выход и DNS). Если проверка не прошла — он сам возвращает предыдущий образ, и при автообновлении эта версия больше не ставится (откат вручную такой отметки не оставляет).

## Откат вручную

`/tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/rollback.rsc" dst-path=zr-rollback.rsc; /import zr-rollback.rsc` (кнопка «откатить» на странице делает то же).

## Полный образ (Hysteria2, TUIC)

«Настройки» → «Hysteria2 и TUIC» → включить. Роутер скачает полный образ (примерно +28 МБ) и перезапустит контейнер. На роутерах с малым свободным местом не включайте.

## Если закрыл страницу и потерял доступ

В терминале роутера: `/file add name=zr-unlock` — через минуту страница откроется для всех.

## Удаление

Процедура проверена на чистом CHR после установки: после неё не остаётся объектов с метками `zr`/`mikrotik-vless`, кроме файлов на диске. Если вы меняли настройки вручную, сверяйтесь со своими объектами (`/ip firewall … print where comment~"zr"`).

Объекты контейнера помечены комментарием `zr…` или `mikrotik-vless`. Удаление по порядку:

```
/container stop [find name=mikrotik-vless]
/container remove [find name=mikrotik-vless]
/ip firewall mangle remove [find comment~"^zr"]
/ip firewall nat remove [find comment~"^zr"]
/ipv6 firewall nat remove [find comment~"^zr"]
/ipv6 address remove [find comment~"^zr"]
/ipv6 route remove [find comment~"^zr"]
/system scheduler remove [find name~"^zr-"]
/system script remove [find name~"^zr-"]
/ipv6 firewall mangle remove [find comment~"^zr"]
/ip firewall filter remove [find comment~"^zr"]
/ip firewall filter remove [find comment="mikrotik-vless REST"]
/ipv6 firewall filter remove [find comment~"^zr"]
/ip dns static remove [find comment~"^zr"]
/ip firewall address-list remove [find comment~"^zr"]
/ipv6 firewall address-list remove [find comment~"^zr"]
/ip route remove [find comment~"mikrotik-vless" or comment~"^zr"]
/routing table remove [find name=zr-tunnel]
/ip address remove [find comment=mikrotik-vless]
/interface veth remove [find name=zr-veth]
# в RouterOS до 7.20 группа называется list, с 7.20 name: выполни ту команду, что не выдаёт ошибку
/container envs remove [find list=zr]
/container envs remove [find name=zr]
/container mounts remove [find list=zr-data]
/container mounts remove [find name=zr-data]
/user remove zr
/user group remove zr
/file remove [find name="zr-unlock"]
```

Файлы на диске роутера (`mikrotik-vless.tar`, каталоги `mikrotik-vless` и `mikrotik-vless-data`, скрипты `zr-*.rsc`) удалите в разделе Files. Если контейнер ставился поверх V2rayMik, интерфейс и таблица называются `veth-mik` и `mik-tunnel` (а не `zr-veth` и `zr-tunnel`), а сам V2rayMik остановлен и не удалён — верните его автозапуск, если нужно. Сервис `www` и `allow-remote-requests` установщик мог включить — верните прежние значения в IP → Services и IP → DNS.

Контейнер также менял настройки роутера: правила FastTrack (добавлено `connection-mark=no-mark`) и параметры DNS (DoH, кэш). Если нужно вернуть как было — снимите `connection-mark=no-mark` с правил `fasttrack-connection` и проверьте `/ip dns`.
