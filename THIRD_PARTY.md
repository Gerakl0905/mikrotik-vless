# Сторонние компоненты

Код этого репозитория распространяется по лицензии MIT (см. [LICENSE](LICENSE)). В образ контейнера входят отдельные программы других авторов — они запускаются как самостоятельные процессы и сохраняют свои лицензии:

| Компонент | Версия в образе | Лицензия | Где |
|---|---|---|---|
| [Xray-core](https://github.com/XTLS/Xray-core) | см. `XRAY_VERSION` в `Dockerfile` | MPL-2.0 | оба образа |
| [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) | см. `HEV_VERSION` в `Dockerfile` | MIT | оба образа |
| [sing-box](https://github.com/SagerNet/sing-box) | см. `SINGBOX_VERSION` в `Dockerfile` | GPL-3.0 (с дополнительным условием об использовании названия) | только полный образ (Hysteria2, TUIC) |
| [Alpine Linux](https://alpinelinux.org/) и его пакеты (`iproute2-minimal`, `ca-certificates-bundle`) | образ закреплён по digest в `Dockerfile` | лицензии пакетов (в основном GPL-2.0, MIT, MPL-2.0) | оба образа |
| Go (стандартная библиотека) | `golang:1.24` | BSD-3-Clause | собранный контроллер |

Исходный код каждой закреплённой версии доступен в репозиториях, ссылки на которые даны выше. Лицензии приведены по данным самих проектов — при сомнениях сверяйтесь с ними.
