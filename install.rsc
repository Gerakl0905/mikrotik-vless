# mikrotik-vless: установка на MikroTik одной командой (RouterOS 7; arm64, arm, x86_64).
# Запуск:  /tool fetch check-certificate=yes url="https://raw.githubusercontent.com/Gerakl0905/mikrotik-vless/dist/install.rsc"; /import install.rsc
# Секретов в команде нет: ссылку подписки вводишь потом на странице http://172.17.0.2:8080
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

:put "1/8 проверяю роутер"
:if ([:len [/system package find name=container]] = 0) do={
  :error "Нет пакета container. System → Packages → Check For Updates → включи container, перезагрузи и запусти команду снова."
}
:local fh [/system resource get free-hdd-space]
:if ($fh < 73400320) do={
  :put ("Внимание: свободно всего " . ($fh / 1048576) . " МБ. Нужно примерно 70 МБ (образ ~21 МБ, распакованный контейнер и копия для отката). Если установка остановится из-за места, освободи место в Files или подключи флешку.")
  :do {
    :foreach d in=[/file find type=disk] do={
      :local dn [/file get $d name]
      :if ($dn != "flash") do={ :put ("В Files есть подключённый диск " . $dn . ". На внутреннем накопителе мало места; можно рассмотреть установку на этот диск вручную. Этот установщик автоматически диск не выбирает и путь установки не меняет.") }
    }
  } on-error={}
}
:local cm ""
:do { :set cm [/system device-mode get container] } on-error={}
:if (($cm != true) && ($cm != "yes")) do={
  :put "Контейнеры выключены. Выполни: /system/device-mode/update container=yes"
  :put "и в течение 5 минут нажми кнопку reset (коротко) или выключи-включи питание. Потом запусти команду снова."
  :error "нужно включить device-mode container"
}

# имена: роутер после V2rayMik сохраняет veth-mik / mik-tunnel, новый — zr-…
:local pfx ""
# на роутерах с папкой flash файлы вне неё пропадают после перезагрузки — контейнер и данные кладём в flash/
:if ([:len [/file find name=flash]] > 0) do={ :set pfx "flash/" }
:local veth "zr-veth"
:if ([:len [/interface veth find name=veth-mik]] > 0) do={ :set veth "veth-mik" }
:local table "zr-tunnel"
:if ([:len [/routing table find name=mik-tunnel]] > 0) do={ :set table "mik-tunnel" }

:put "2/8 скачиваю образ (~22 МБ): сначала образ, потом любые изменения на роутере"
/tool fetch check-certificate=yes url=($base . "/" . $img) dst-path=($pfx . "mikrotik-vless.tar")

:put "3/8 сеть контейнера ($veth, таблица $table)"
:if ([:len [/interface veth find name=$veth]] = 0) do={
  :do { /interface veth add name=$veth address=172.17.0.2/24,fd17:0:0:1::2/64 gateway=172.17.0.1 gateway6=fd17:0:0:1::1 comment="mikrotik-vless" } on-error={
    /interface veth add name=$veth address=172.17.0.2/24 gateway=172.17.0.1 comment="mikrotik-vless"
  }
} else={
  :do { /interface veth set [find name=$veth] address=172.17.0.2/24,fd17:0:0:1::2/64 gateway=172.17.0.1 gateway6=fd17:0:0:1::1 } on-error={}
}
:if ([:len [/ip address find address="172.17.0.1/24"]] = 0) do={ /ip address add address=172.17.0.1/24 interface=$veth comment="mikrotik-vless" }
:if ([:len [/routing table find name=$table]] = 0) do={ /routing table add name=$table fib }
:if ([:len [/ip route find routing-table=$table dst-address=0.0.0.0/0 gateway=172.17.0.2]] = 0) do={
  /ip route add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-table=$table comment="mikrotik-vless"
}
# контейнер выключен → трафик для VPN отбрасывается, а не уходит напрямую
:if ([:len [/ip route find routing-table=$table dst-address=0.0.0.0/0 blackhole]] = 0) do={
  /ip route add dst-address=0.0.0.0/0 blackhole distance=250 routing-table=$table comment="zr: fail closed (container down)"
}
/ip dns set allow-remote-requests=yes

:put "4/8 пользователь zr для REST (пароль случайный, только из контейнера)"
:local pass [:rndstr length=32 from="abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"]
:if ([:len [/user group find name=zr]] = 0) do={ /user group add name=zr policy=read,write,api,rest-api,test,!sensitive } else={ /user group set [find name=zr] policy=read,write,api,rest-api,test,!sensitive }
:if ([:len [/user find name=zr]] = 0) do={ /user add name=zr group=zr address=172.17.0.2/32 password=$pass } else={ /user set [find name=zr] group=zr address=172.17.0.2/32 password=$pass }

:put "5/8 REST только из контейнера"
:local wa [/ip service get www address]
:local wp [/ip service get www port]
:if ($wp != 80) do={ :put ("Сервис www (HTTP) использует порт " . $wp . ": учитываю его в правиле фаервола и настройках REST контейнера.") }
:if ([:len [/ip service find name=www disabled=yes]] > 0) do={ /ip service set www disabled=no address=172.17.0.2/32 } else={
  :do { :if (([:len $wa] > 0) && ([:find [:tostr $wa] "172.17.0."] = nil)) do={ /ip service set www address=($wa, "172.17.0.2/32") } } on-error={ :put "проверь: IP → Services → www должен пускать 172.17.0.2" }
  :if ([:len $wa] = 0) do={ :put "Внимание: сервис www (HTTP) уже был включён без ограничения по адресам, он открыт всей локальной сети. Рекомендуется ограничить: IP → Services → www → Available From = 172.17.0.2/32 (и свои адреса, если ты открываешь WebFig)." }
}
# пакеты контейнера приходят на интерфейс, где висит 172.17.0.1 (veth, а если он в мосту — сам мост)
:local rif $veth
:do { :set rif [/ip address get [find address="172.17.0.1/24"] interface] } on-error={}
:if ([:len [/ip firewall filter find comment="mikrotik-vless REST"]] = 0) do={
  /ip firewall filter add chain=input in-interface=$rif src-address=172.17.0.2 protocol=tcp dst-port=$wp action=accept comment="mikrotik-vless REST"
} else={ /ip firewall filter set [find comment="mikrotik-vless REST"] in-interface=$rif dst-port=$wp }
# первое блокирующее правило в порядке input; без регулярных выражений для старых RouterOS 7
:local block ""
:foreach r in=[/ip firewall filter find chain=input] do={
  :local a [/ip firewall filter get $r action]
  :if (([:len $block] = 0) && (($a = "drop") || ($a = "reject"))) do={ :set block $r }
}
:if ([:len $block] > 0) do={ /ip firewall filter move [find comment="mikrotik-vless REST"] destination=$block }

:put "6/8 настройки контейнера"
# меняем только свои ключи, остальные (если кто-то добавил) не трогаем
:foreach k in={"ROS_URL";"ROS_USER";"ROS_PASS";"ZR_BASE";"TZ"} do={ /container envs remove [find list=zr key=$k] }
/container envs add list=zr key=ROS_URL value=("http://172.17.0.1:" . $wp)
/container envs add list=zr key=ROS_USER value=zr
/container envs add list=zr key=ROS_PASS value=$pass
/container envs add list=zr key=ZR_BASE value=$base
/container envs add list=zr key=TZ value="Europe/Moscow"
:if ([:len [/container mounts find list=zr-data]] = 0) do={ /container mounts add list=zr-data src=("/" . $pfx . "mikrotik-vless-data") dst=/data }

:put "7/8 останавливаю V2rayMik, если есть (не удаляю)"
:local v [/container find name=v2raymik]
:if ([:len $v] > 0) do={ :do { /container stop $v } on-error={}; /container set $v start-on-boot=no; :delay 5s }
:local old [/container find name=mikrotik-vless]
:if ([:len $old] > 0) do={ :do { /container stop $old } on-error={}; :delay 5s; /container remove $old; :delay 3s }
/container add file=($pfx . "mikrotik-vless.tar") interface=$veth root-dir=($pfx . "mikrotik-vless") envlist=zr mountlists=zr-data start-on-boot=yes logging=yes name=mikrotik-vless

:put "8/8 жду распаковку и запускаю"
:local ok false
:local i 0
:while ((!$ok) && ($i < 60)) do={
  :delay 3s
  :do { /container start [find name=mikrotik-vless]; :set ok true } on-error={}
  :set i ($i + 1)
}
:do { /file remove [find name=($pfx . "mikrotik-vless.tar")] } on-error={}
:do { /file remove install.rsc } on-error={}
:if ($ok) do={
  :put "ГОТОВО. Открой с компьютера или телефона в домашней сети: http://172.17.0.2:8080"
  :put "и вставь ссылку подписки — дальше всё на странице."
} else={ :put "Не запустился за 3 минуты — пришли вывод: /log print where topics~\"container\"" }
