# A favorite's hash, filesystem, mount options and read_only reach veracrypt;
# keyfiles may also live under /etc/veracrypt/.
inroot 'rm -f /tmp/vcstub.state /tmp/vcstub.mountargs; mkdir -p /etc/veracrypt; : > /etc/veracrypt/k1'
cat > "$TR/etc/config/veracrypt" <<'CFG'
config settings 'main'
	option timeout '300'

config volume 'ro'
	option volume '/mnt/usb/a.hc'
	option mountpoint '/mnt/RO'
	option hash 'HMAC-SHA-512'
	option filesystem 'ntfs3'
	option read_only '1'
	option keyfiles '/etc/veracrypt/k1'
CFG
r=$(rpc run '{"action":"mount","name":"ro","password":"x"}')
need_job "$r" "mount read-only favorite"
r=$(wait_job "$J")
expect "read-only favorite mounts" "$(field "$r" '@.ok')" true
a=$(cat "$TR/tmp/vcstub.mountargs" 2>/dev/null)
for w in --hash=HMAC-SHA-512 --filesystem=ntfs3 --mount-options=nokernelcrypto,ro --fs-options=ro --keyfiles=/etc/veracrypt/k1; do
	case " $a " in *" $w "*) ok "favorite mount passes $w" ;; *) nok "favorite mount passes $w" "$a" ;; esac
done

inroot 'rm -f /tmp/vcstub.state /tmp/vcstub.mountargs'
r=$(rpc run '{"action":"auto-mount","auto_mount":"favorites","password":"x"}')
r=$(wait_job "$(field "$r" '@.job')")
a=$(cat "$TR/tmp/vcstub.mountargs" 2>/dev/null)
case " $a " in *" --mount-options=nokernelcrypto,ro "*" --fs-options=ro "*) ok "auto-mount honours read_only" ;; *) nok "auto-mount honours read_only" "$a" ;; esac

r=$(rpc run '{"action":"mount","volume":"/mnt/usb/b.hc","mountpoint":"/mnt/B","password":"x","hash":"sha-512;id"}')
expect "hash with a shell character refused" "$(field "$r" '@.ok')" false
r=$(rpc run '{"action":"mount","volume":"/mnt/usb/b.hc","mountpoint":"/mnt/B","password":"x","keyfiles":"/etc/veracrypt/../shadow"}')
expect "keyfile escaping /etc/veracrypt refused" "$(field "$r" '@.ok')" false
r=$(rpc run '{"action":"mount","volume":"/mnt/usb/b.hc","mountpoint":"/mnt/B","password":"x","keyfiles":"/etc/veracryptx"}')
expect "keyfile next to /etc/veracrypt refused" "$(field "$r" '@.ok')" false
inroot 'rm -f /tmp/vcstub.state /tmp/vcstub.mountargs; rm -rf /etc/veracrypt'
printf "config settings 'main'\n\toption timeout '300'\n" > "$TR/etc/config/veracrypt"
