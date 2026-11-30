# mikrotik-vless

**Контейнер для MikroTik: заблокированные сайты идут через VPN, остальное — напрямую. Для всех устройств дома, без программ на телефонах и приставках.**

*English: a RouterOS 7 container that routes only blocked sites through your VPN (Xray + sing-box) and everything else directly, for every device on the LAN. Russian-speaking audience; documentation is in Russian.*

> Статус: бета. Работает на hAP ax³ (arm64); установка проверялась также на CHR (x86). Используйте на свой риск и следите за [CHANGELOG](CHANGELOG.md).

## Что это и зачем

Часть сайтов (Telegram, Discord, YouTube и другие) без VPN не открывается. Обычно VPN ставят отдельно на каждый телефон, телевизор и компьютер. Здесь VPN работает **на роутере**: устройствам дома ничего настраивать не нужно. Заблокированные сайты сами идут через VPN, а всё остальное (банки, госуслуги, обычные сайты) — напрямую и без замедления.

```mermaid
flowchart LR
  D["Устройства дома: телефон, ТВ, приставка, компьютер"] --> R["Роутер MikroTik"]
  R -->|"обычный сайт"| I(("Интернет"))
  R -->|"сайт из списка заблокированных"| C["Контейнер mikrotik-vless на роутере"]
  C --> V["Ваш VPN-сервер"]
  V --> I
```

Если VPN вдруг перестаёт работать, нужные сайты **не** начинают ходить напрямую «в обход»: трафик блокируется, пока выход не восстановится или контейнер не переключится на другой сервер подписки.

## Что умеет

- **Любая подписка**: VLESS (Reality, TLS, WS, gRPC, XHTTP, HTTPUpgrade), VMess, Trojan, Shadowsocks; ссылки (текст или base64), Clash/Mihomo, Xray JSON (в т.ч. Remnawave), sing-box JSON. Вместо подписки можно вставить ссылки серверов. Hysteria2 и TUIC — в полном образе.
- **Умная маршрутизация**: списки доменов/адресов (itdoginfo «Russia inside») + детектор «не открывается напрямую, но открывается через VPN» + готовые сервисы (Telegram, Discord, YouTube, Roblox, ИИ…) галочками.
- **Режимы устройств**: «как все», «всё через VPN, кроме российских сетей», «всё напрямую».
- **Выбор сервера**: замер скорости, переключение при отказе, ручной порядок.
- **DNS через DoH** с проверкой ответов и автопереключением; **IPv6**; защита от утечек мимо VPN (fail closed).
- **Страница настроек** с мастером первой настройки, необязательным паролем, блокировкой по MAC, своим Telegram-ботом, обновлениями с автоматическим откатом.
- **Архитектуры**: arm64, arm (v7), x86_64. Лёгкий образ (~22 МБ) и полный с sing-box (~50 МБ).

## Быстрый старт

Нужен MikroTik с RouterOS 7 и пакетом `container` (подробно — [docs/install.md](docs/install.md)):

```
/tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/install.rsc"; /import install.rsc
```

Раздача идёт из ветки `dist` (её собирает CI при выпуске версии), поэтому команда заработает, когда репозиторий станет публичным и выйдет первый выпуск.

Потом открой `http://172.17.0.2:8080` и вставь ссылку подписки. Секретов в команде установки нет. Пошаговая инструкция для людей: [docs/guide-ru.md](docs/guide-ru.md).

## Документация

| Документ | О чём |
|---|---|
| [docs/guide-ru.md](docs/guide-ru.md) | Инструкция для пользователя: установка, страница, уведомления, обновления, что делать, если не работает |
| [docs/install.md](docs/install.md) | Требования, установка, обновление, откат, удаление |
| [docs/configuration.md](docs/configuration.md) | Переменные окружения и метки в RouterOS |
| [docs/architecture.md](docs/architecture.md) | Как это устроено внутри |
| [SECURITY.md](SECURITY.md) | Модель безопасности и как сообщить об уязвимости |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Как собрать, проверить и предложить изменение |
| [CHANGELOG.md](CHANGELOG.md) | История изменений |
| [THIRD_PARTY.md](THIRD_PARTY.md) | Лицензии сторонних компонентов образа |

## Структура репозитория

```
cmd/zrouter/   контроллер на Go (только стандартная библиотека)
rootfs/        entrypoint и конфиг hev-socks5-tunnel для образа
routeros/      install.rsc, update.rsc, rollback.rsc
docs/          документация
Dockerfile     сборка образа, версии Xray/hev/sing-box закреплены по SHA256
```

## Сборка и проверка

```
go vet ./... && go test ./...
docker buildx build --platform linux/arm64 --build-arg FLAVOR=lite -t mikrotik-vless .
```

`FLAVOR=full` добавляет sing-box. Подробнее — [CONTRIBUTING.md](CONTRIBUTING.md).

## Лицензия

MIT, см. [LICENSE](LICENSE). Сторонние компоненты образа — в [THIRD_PARTY.md](THIRD_PARTY.md).
