# mikrotik-vless: откат на предыдущую версию образа (настройки и данные сохраняются)
:local base "https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist"
:if ([:pick $base 0 8] != "https://") do={ :error "ZR_BASE должен начинаться с https://" }
# образ под архитектуру роутера: arm64 (hAP ax², ax³, RB5009…), arm (hAP ac², ac³…), x86_64 (CHR)
:local arch [/system resource get architecture-name]
:local img "mikrotik-vless-arm64-prev.tar"
:if ($arch = "arm") do={ :set img "mikrotik-vless-arm-prev.tar" }
:if ($arch = "x86_64") do={ :set img "mikrotik-vless-amd64-prev.tar" }
:if (($arch != "arm64") && ($arch != "arm") && ($arch != "x86_64")) do={ :error ("архитектура " . $arch . " не поддерживается") }
# лёгкий образ или полный (с sing-box для Hysteria2/TUIC): переменная контейнера ZR_FLAVOR=full
:local flav ""
:do { :set flav [/container envs get [find key=ZR_FLAVOR] value] } on-error={}
# после неудачной смены образа (лёгкий ↔ полный) возвращаем тот, что был до неё
:local pf ""
:do { :set pf [/container envs get [find key=ZR_PREV_FLAVOR] value] } on-error={}
:if ($pf != "") do={
  :set flav $pf
  :do { /container envs remove [find key=ZR_FLAVOR] } on-error={}
  :if ($pf = "full") do={ :do { /container envs add list=zr key=ZR_FLAVOR value=full } on-error={ :do { /container envs add name=zr key=ZR_FLAVOR value=full } on-error={} } }
  :do { /container envs remove [find key=ZR_PREV_FLAVOR] } on-error={}
}
:if ($flav = "full") do={ :local nl [:len "mikrotik-vless"]; :set img ([:pick $img 0 $nl] . "-full" . [:pick $img $nl [:len $img]]) }
:local pfx ""
# на роутерах с папкой flash файлы вне неё пропадают после перезагрузки — контейнер и данные кладём в flash/
:if ([:len [/file find name=flash]] > 0) do={ :set pfx "flash/" }
:local veth "zr-veth"
:if ([:len [/interface veth find name=veth-mik]] > 0) do={ :set veth "veth-mik" }
:put "1/3 скачиваю предыдущий образ"
/tool fetch check-certificate=yes url=($base . "/" . $img) dst-path=($pfx . "mikrotik-vless.tar")
:put "2/3 меняю контейнер"
:local old [/container find name=mikrotik-vless]
:if ([:len $old] > 0) do={ :do { /container stop $old } on-error={}; :delay 5s; /container remove $old; :delay 3s }
/container add file=($pfx . "mikrotik-vless.tar") interface=$veth root-dir=($pfx . "mikrotik-vless") envlist=zr mountlists=zr-data start-on-boot=yes logging=yes name=mikrotik-vless
:put "3/3 запускаю"
:local ok false
:local i 0
:while ((!$ok) && ($i < 60)) do={
  :delay 3s
  :do { /container start [find name=mikrotik-vless]; :set ok true } on-error={}
  :set i ($i + 1)
}
:do { /file remove [find name=($pfx . "mikrotik-vless.tar")] } on-error={}
:do { /file remove zr-rollback.rsc } on-error={}
:do { /system scheduler remove [find name=zr-rollback] } on-error={}
:if ($ok) do={ :log warning "mikrotik-vless: откат выполнен"; :put "Откат выполнен" } else={ :put "Откат не запустился — пришли /log print where topics~\"container\"" }
