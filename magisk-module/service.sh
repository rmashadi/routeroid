#!/system/bin/sh
# Install every CA in $MODDIR/certs (files named <subject_hash_old>.0) into the system trust store at each boot.
MODDIR=${0%/*}
DST=/system/etc/security/cacerts
LOG=$MODDIR/log.txt
TUC=/data/adb/modules/trustusercerts/log.txt        # optional: wait for the "Always Trust User Certs" module
log() { echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"; }

install_all() {
  rc=0
  for c in "$MODDIR"/certs/*.0; do
    [ -f "$c" ] || continue
    n=$(basename "$c")
    cp "$c" "$DST/$n" && chown root:root "$DST/$n" && chmod 644 "$DST/$n" || { rc=1; continue; }
    chcon u:object_r:system_security_cacerts_file:s0 "$DST/$n" 2>/dev/null || chcon u:object_r:system_file:s0 "$DST/$n"
  done
  return $rc
}
missing() {
  for c in "$MODDIR"/certs/*.0; do [ -f "$c" ] || continue; cmp -s "$c" "$DST/$(basename "$c")" || return 0; done
  return 1
}

: > "$LOG"
while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done
log "boot completed"
w=0
while [ -f "$TUC" ] && [ $w -lt 120 ]; do grep -q "Finished injecting certs" "$TUC" 2>/dev/null && break; sleep 2; w=$((w + 2)); done
log "waited ${w}s"

# make sure the directory is a writable tmpfs overlay
if ! mount | grep -q " on $DST type tmpfs"; then
  log "no tmpfs overlay, creating one"
  mkdir -p /dev/pcs_tmp && cp "$DST"/* /dev/pcs_tmp/
  mount -t tmpfs tmpfs "$DST" && cp /dev/pcs_tmp/* "$DST"/
  chown root:root "$DST"/*; chmod 644 "$DST"/*
  chcon u:object_r:system_security_cacerts_file:s0 "$DST"/* 2>/dev/null
  rm -rf /dev/pcs_tmp
fi
install_all && log "CA(s) installed" || log "FAILED to install a CA"

# watch for 10 minutes and re-install if the overlay is rebuilt by another module
i=0
while [ $i -lt 60 ]; do sleep 10; missing && install_all && log "CA(s) re-installed"; i=$((i + 1)); done
log "monitor finished"
