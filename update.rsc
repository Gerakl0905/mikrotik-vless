# mikrotik-vless: обновление образа (настройки, пароль и данные сохраняются).
# Через 5 минут после запуска проверяет /health (выход и DNS); не отвечает — сам откатывает на предыдущую версию.
:local base "https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist"
:if ([:pick $base 0 8] != "https://") do={ :error "ZR_BASE должен начинаться с https://" }
# образ под архитектуру роутера: arm64 (hAP ax², ax³, RB5009…), arm (hAP ac², ac³…), x86_64 (CHR)
:local arch [/system resource get architecture-name]
:local img "mikrotik-vless-arm64.tar"
:if ($arch = "arm") do={ :set img "mikrotik-vless-arm.tar" }
:if ($arch = "x86_64") do={ :set img "mikrotik-vless-amd64.tar" }
:if (($arch != "arm64") && ($arch != "arm") && ($arch != "x86_64")) do={ :error ("архитектура " . $arch . " не поддерживается") }
# лёгкий образ или полный (с sing-box для Hysteria2/TUIC): переменная контейнера ZR_FLAVOR=full
:local flav ""
:do { :set flav [/container envs get [find key=ZR_FLAVOR] value] } on-error={}
:if ($flav = "full") do={ :local nl [:len "mikrotik-vless"]; :set img ([:pick $img 0 $nl] . "-full" . [:pick $img $nl [:len $img]]) }
:local pfx ""
# на роутерах с папкой flash файлы вне неё пропадают после перезагрузки — контейнер и данные кладём в flash/
:if ([:len [/file find name=flash]] > 0) do={ :set pfx "flash/" }
:local veth "zr-veth"
:if ([:len [/interface veth find name=veth-mik]] > 0) do={ :set veth "veth-mik" }
:do { /system scheduler remove [find name=zr-update] } on-error={}
# права пользователю контейнера: планировщик обновлений (fetch/import)
:do { /user group set [find name=zr] policy=read,write,api,rest-api,test,!sensitive } on-error={}
:put "1/4 скачиваю образ"
/tool fetch check-certificate=yes url=($base . "/" . $img) dst-path=($pfx . "mikrotik-vless.tar")
:put "2/4 останавливаю и удаляю старый контейнер"
# страховка на случай отключения питания между удалением старого и добавлением нового контейнера:
# после загрузки роутера, если контейнера нет, откатываемся (задача убирается, как только новый контейнер добавлен)
:do { /system scheduler remove [find name=zr-recover] } on-error={}
:do { /system script remove [find name=zr-recover] } on-error={}
/system script add name=zr-recover dont-require-permissions=yes source={
  :delay 90s
  :if ([:len [/container find name=mikrotik-vless]] = 0) do={
    :log warning "mikrotik-vless: после перезагрузки контейнера нет — откатываю"
    /tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/rollback.rsc" dst-path=zr-rollback.rsc
    /import zr-rollback.rsc
  }
  /system scheduler remove [find name=zr-recover]
}
/system scheduler add name=zr-recover start-time=startup on-event="/system script run zr-recover"
:local old [/container find name=mikrotik-vless]
:if ([:len $old] > 0) do={ :do { /container stop $old } on-error={}; :delay 5s; /container remove $old; :delay 3s }
:put "3/4 ставлю новый"
# IPv6 к контейнеру (ULA, наружу не видно) и адрес обновлений
:do { /interface veth set [find name=$veth] address=172.17.0.2/24,fd17:0:0:1::2/64 gateway6=fd17:0:0:1::1 } on-error={ :put "veth: IPv6 адрес не задан" }
:if ([:len [/container envs find key=ZR_BASE]] = 0) do={ /container envs add list=zr key=ZR_BASE value=$base }
# старый контейнер уже удалён: если новый не добавился (битый образ, нет места) — сразу откатываемся, а не оставляем роутер без VPN
:local added false
:do { /container add file=($pfx . "mikrotik-vless.tar") interface=$veth root-dir=($pfx . "mikrotik-vless") envlist=zr mountlists=zr-data start-on-boot=yes logging=yes name=mikrotik-vless; :set added true } on-error={}
:if (!$added) do={
  :put "Не удалось добавить новый контейнер, откатываю на предыдущую версию"
  :log warning "mikrotik-vless: обновление не добавилось — откатываю"
  /tool fetch check-certificate=yes url=($base . "/rollback.rsc") dst-path=zr-rollback.rsc
  /import zr-rollback.rsc
  :error "обновление не удалось, выполнен откат"
}
:do { /system scheduler remove [find name=zr-recover] } on-error={}
:do { /system script remove [find name=zr-recover] } on-error={}
:put "4/4 жду распаковку и запускаю"
:local ok false
:local i 0
:while ((!$ok) && ($i < 60)) do={
  :delay 3s
  :do { /container start [find name=mikrotik-vless]; :set ok true } on-error={}
  :set i ($i + 1)
}
:do { /file remove [find name=($pfx . "mikrotik-vless.tar")] } on-error={}
:do { /file remove zr-update.rsc } on-error={}
# проверка через 5 минут, при неудаче — откат
:do { /system script remove [find name=zr-check] } on-error={}
:do { /system scheduler remove [find name=zr-check] } on-error={}
/system script add name=zr-check dont-require-permissions=yes source={
  :local good false
  :local n 0
  :while ((!$good) && ($n < 3)) do={
    :do { /tool fetch url="http://172.17.0.2:8080/health" output=none; :set good true } on-error={ :delay 20s }
    :set n ($n + 1)
  }
  /system scheduler remove [find name=zr-check]
  :if (!$good) do={
    :log warning "mikrotik-vless: после обновления не работает — откатываю"
    /tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/rollback.rsc" dst-path=zr-rollback.rsc
    /import zr-rollback.rsc
  } else={ :log info "mikrotik-vless: обновление проверено"; :do { /container envs remove [find key=ZR_PREV_FLAVOR] } on-error={} }
}
/system scheduler add name=zr-check interval=5m on-event="/system script run zr-check"
:if ($ok) do={ :put "ГОТОВО. Статус: http://172.17.0.2:8080 (через 5 минут сам проверит работу)" } else={ :put "Не запустился за 3 минуты — пришли /log print where topics~\"container\"" }
