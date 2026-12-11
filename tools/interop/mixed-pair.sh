#!/usr/bin/env bash
# mixed-pair.sh: two sumchain release binaries (OLD and NEW) run together on loopback, and the network they form is
# checked phase by phase. It answers one question before a rolling upgrade: do the deployed release and the next one
# interoperate on the target architecture?
#
#   bash tools/interop/mixed-pair.sh --old <sumchain> --new <sumchain> --old-commit <40-hex> --new-commit <40-hex> \
#        --template <genesis.json> --out <dir>
#
# Everything is local: 127.0.0.1 only, fresh throwaway validator keys generated here, a fresh chain (id 1337) whose
# parameters are the template's with every activation gate it sets moved to height 0 and peer-protocol declaration (P)
# and the node-registry rule (H) required from height 0, so a peer's blocks are admitted only after its handshake
# digest is verified. No production host, key, genesis or configuration is read.
#
# Nodes: v0 (validator, OLD), v1 (validator, NEW), f2 (follower, OLD); both validators produce in turn.
#   A1 mixed: handshakes both ways, each validator imports the other's blocks, the follower imports both, every
#      height in the checked range has the same hash and state root on all three, and activation, protocol and
#      handshake digests, the gate-name set, schema and consensus-configuration commitment are equal.
#   A2 v1 (NEW) restarted: it reconnects and the checks of A1 hold again.
#   A3 f2 moved OLD -> NEW on its own database (one rolling step).
#   A4 v1 rolled back NEW -> OLD on the database NEW wrote (rollback on a test database).
#   A5/A6 control, all OLD: f2 back to OLD, then v1 (OLD) restarted. A node redials its bootnodes only when it has no
#      peer at all, so after a single restart the follower may keep one peer; the control shows the same with OLD only.
# Exit 0 only if every check passes. Writes the timeline and every node log under <out>.
set -uo pipefail
OLD="" NEW="" OLDC="" NEWC="" TPL="" OUT=""
while [ $# -gt 0 ]; do
  case $1 in
    --old) OLD=$2; shift 2 ;; --new) NEW=$2; shift 2 ;; --old-commit) OLDC=$2; shift 2 ;; --new-commit) NEWC=$2; shift 2 ;;
    --template) TPL=$2; shift 2 ;; --out) OUT=$2; shift 2 ;;
    *) echo "usage: mixed-pair.sh --old BIN --new BIN --old-commit C --new-commit C --template GENESIS --out DIR"; exit 2 ;;
  esac
done
[ -x "$OLD" ] && [ -x "$NEW" ] && [[ $OLDC =~ ^[0-9a-f]{40}$ ]] && [[ $NEWC =~ ^[0-9a-f]{40}$ ]] && [ -r "$TPL" ] && [ -n "$OUT" ] \
  || { echo "usage: mixed-pair.sh --old BIN --new BIN --old-commit C --new-commit C --template GENESIS --out DIR"; exit 2; }
command -v python3 >/dev/null && command -v curl >/dev/null || { echo "needs python3 and curl"; exit 2; }
E=$OUT/run; mkdir -p "$E" || exit 2; : > "$E/timeline.txt"
OLD=$(cd "$(dirname "$OLD")" && pwd)/$(basename "$OLD"); NEW=$(cd "$(dirname "$NEW")" && pwd)/$(basename "$NEW")
NODES=(v0 v1 f2); P2P=(39933 49933 59933); RPC=(38545 48545 58545); HEALTH=(38546 48546 58546)
FAILS=0
s256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }
log() { local l; l="$(ts) $*"; echo "$l" >> "$E/timeline.txt"; echo "$l"; }
check() { if [ -n "$3" ] && [ "$2" = "$3" ]; then log "PASS $1 = $2"; else log "FAIL $1: got '$2' want '$3'"; FAILS=$((FAILS+1)); fi; }
val() { log "VAL $1=$2"; }
die() { log "DIE $*"; stop_all; exit 3; }
idx() { case $1 in v0) echo 0 ;; v1) echo 1 ;; f2) echo 2 ;; esac; }
rpcp() { curl -s -m 10 -X POST "http://127.0.0.1:$1" -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" </dev/null; }
rpc() { rpcp "${RPC[$(idx "$1")]}" "${@:2}"; }
jq_() { python3 -I -c "import json,sys
try: r=json.load(sys.stdin).get('result')
except Exception: r=None
print($1)" 2>/dev/null; }
head_of() { rpc "$1" sum_blockNumber | jq_ "r"; }
block_at() { rpc "$1" sum_getBlockByHeight "[$2]" | jq_ "r['hash']+' '+r['state_root'] if r else ''"; }
act_line() { rpc "$1" chain_getActivationStatus | jq_ "r['digest']+' '+r['protocol_digest']+' '+(r.get('handshake_digest') or '-')+' '+str(len(r['gates']))+' '+(','.join(g['gate']+'='+str(g['height']) for g in r['gates'] if g['height'] is not None) or '-')"; }
ccfg_line() { rpc "$1" chain_getConsensusConfig | jq_ "str(r['schema'])+' '+r['commitment']+' '+r['running_commitment']"; }
gate_set_line() { rpc "$1" chain_getActivationStatus | jq_ "str(len(r['gates']))+' '+__import__('hashlib').sha256(','.join(sorted(g['gate'] for g in r['gates'])).encode()).hexdigest()[:16]"; }
peers_of() { rpc "$1" node_info | jq_ "r['peer_count']"; }
installed() { s256 "$E/$1/bin/sumchain"; }
build_of() { [ "$(installed "$1")" = "$OLD_SHA" ] && echo OLD || echo NEW; }
pid_of() { [ -s "$E/$1/pid" ] && cat "$E/$1/pid"; }
alive() { local p; p=$(pid_of "$1") || return 1; [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
install_bin() { rm -f "$E/$1/bin/sumchain"; mkdir -p "$E/$1/bin"; cp "$2" "$E/$1/bin/sumchain"; chmod 0555 "$E/$1/bin/sumchain"; log "$1 installed $("$E/$1/bin/sumchain" --version) sha $(installed "$1")"; }
start_node() {
  local v=$1; alive "$v" && die "$v already running"
  echo "=== start $(ts) $("$E/$v/bin/sumchain" --version)" >> "$E/$v/node.log"
  wc -c < "$E/$v/node.log" | tr -d ' ' > "$E/$v/log.offset"
  # exec: the recorded PID is the node's own (a backgrounded `cd && nohup ...` list would record a wrapper shell's
  # PID, and stopping that would leave the node running and its database locked).
  ( cd "$E/$v" || exit 1; exec nohup "$E/$v/bin/sumchain" run --config "$E/$v/config.toml" --genesis "$E/genesis.json" >> "$E/$v/node.log" 2>&1 ) &
  echo $! > "$E/$v/pid"; sleep 2
  alive "$v" || die "$v exited at once after its start (see $E/$v/node.log)"
  log "$v started pid $(pid_of "$v") ($("$E/$v/bin/sumchain" --version))"; }
node_procs() { pgrep -f -- "--config $E/$1/config.toml" 2>/dev/null | tr '\n' ' '; }
stop_node() {
  local v=$1 p i; p=$(pid_of "$v") || true
  if [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; then
    kill -TERM "$p"; for i in $(seq 1 120); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
    kill -0 "$p" 2>/dev/null && { kill -KILL "$p" 2>/dev/null; log "$v did not stop on SIGTERM: killed"; FAILS=$((FAILS+1)); }
  fi
  for i in $(seq 1 60); do [ -z "$(node_procs "$v")" ] && break; sleep 0.5; done
  [ -z "$(node_procs "$v")" ] || { log "FAIL $v: a node process remains after the stop: $(node_procs "$v")"; FAILS=$((FAILS+1)); }
  rm -f "$E/$v/pid"; log "$v stopped"; }
stop_all() { local v; for v in "${NODES[@]}"; do stop_node "$v"; done; }
trap 'rc=$?; stop_all >/dev/null 2>&1; exit $rc' EXIT   # keep the real exit status: a crash must fail the run
since_start() { tail -c +$(( $(cat "$E/$1/log.offset") + 1 )) "$E/$1/node.log" | sed 's/\x1b\[[0-9;]*m//g'; }
wait_height() { local i; for i in $(seq 1 $(( $3 * 2 ))); do [ "$(head_of "$1")" -ge "$2" ] 2>/dev/null && return 0; sleep 0.5; done; return 1; }
wait_up() { local i; for i in $(seq 1 120); do [ -n "$(head_of "$1")" ] && [ "$(head_of "$1")" != None ] && return 0; sleep 0.5; done; return 1; }
start_all() { local v; for v in "${NODES[@]}"; do start_node "$v"; wait_up "$v" || die "$v did not come up"; done; }
# agree <n>: every node moves at least n blocks past the largest current head; every height in that range has the same
# hash and state root on all three.
agree() {
  local n=$1 hm=0 h v from to x ref
  for v in "${NODES[@]}"; do h=$(head_of "$v"); [ "$h" -gt "$hm" ] 2>/dev/null && hm=$h; done
  from=$((hm + 1)); to=$((from + n - 1))
  for v in "${NODES[@]}"; do wait_height "$v" "$to" $((n * 6 + 60)) || { check "agree_${n}_reached_on_$v" no yes; return 1; }; done
  for h in $(seq "$from" "$to"); do
    ref=$(block_at v0 "$h"); [ -n "$ref" ] || { check "agree_at_$h v0" empty "a block"; return 1; }
    for v in v1 f2; do x=$(block_at "$v" "$h"); [ "$x" = "$ref" ] || { check "agree_at_$h $v" "'$x' vs '$ref'" equal; return 1; }; done
  done
  check "agree_${n}_blocks" "$from..$to equal on all three" "$from..$to equal on all three"; }
# Heights a node logged as Produced / Imported since its last start; cross <producer> <importer>: how many of the
# producer's blocks the importer imported (text-sorted for comm).
heights_of() { since_start "$1" | sed -nE "s/.* $2 block 0x[0-9a-f]+ at height ([0-9]+).*/\1/p" | sort -u; }
cross() { comm -12 <(heights_of "$1" Produced) <(heights_of "$2" Imported) | wc -l | tr -d ' '; }
evidence() { # evidence <label> full|partial
  local L=$1 M=${2:-full} v a0 ax c0 cx g0 gx want p x01 x10 x02 x12
  read -r -a a0 <<< "$(act_line v0)"; read -r -a c0 <<< "$(ccfg_line v0)"; g0=$(gate_set_line v0)
  val "$L v0 act" "${a0[*]}"; val "$L v0 ccfg" "${c0[*]}"; val "$L v0 gate-name set (count sha)" "$g0"
  for v in v1 f2; do
    read -r -a ax <<< "$(act_line "$v")"; read -r -a cx <<< "$(ccfg_line "$v")"; gx=$(gate_set_line "$v")
    check "$L activation digest v0/$v" "${ax[0]:-y}" "${a0[0]:-x}"
    check "$L protocol digest v0/$v" "${ax[1]:-y}" "${a0[1]:-x}"
    check "$L handshake digest v0/$v" "${ax[2]:-y}" "${a0[2]:-x}"
    check "$L gates declared v0/$v" "${ax[3]:-y}" "${a0[3]:-x}"
    check "$L gates set v0/$v" "${ax[4]:-y}" "${a0[4]:-x}"
    check "$L gate-name set v0/$v" "$gx" "$g0"
    check "$L schema v0/$v" "${cx[0]:-y}" "${c0[0]:-x}"
    check "$L consensus config commitment v0/$v" "${cx[1]:-y}" "${c0[1]:-x}"
    check "$L running commitment v0/$v" "${cx[2]:-y}" "${c0[2]:-x}"
  done
  for v in "${NODES[@]}"; do
    p=$(peers_of "$v")
    if [ "$M" = full ] || [ "$v" = v0 ]; then check "$L $v peer_count" "$p" 2; else check "$L $v peer_count >= 1 (partial)" "$([ "$p" -ge 1 ] 2>/dev/null && echo yes || echo no) ($p)" "yes ($p)"; fi
    want=$({ [ "$M" = full ] || [ "$v" = v0 ]; } && echo 2 || echo 1)
    check "$L $v compatibility handshakes accepted >= $want" "$([ "$(since_start "$v" | grep -c 'compatibility handshake accepted')" -ge "$want" ] && echo yes || echo no)" yes
    check "$L $v refused/incompatible lines" "$(since_start "$v" | grep -ciE 'incompatible|handshake refused|refusing peer')" 0
    check "$L $v ERROR lines" "$(since_start "$v" | grep -c ' ERROR ')" 0
    val "$L $v version" "$(rpc "$v" node_info | jq_ "r['version']") ($(build_of "$v"))"
    since_start "$v" | grep -E 'compatibility handshake accepted|Connected to peer' | cut -c1-220 | sed "s/^/  $L $v: /" >> "$E/timeline.txt"
  done
  x01=$(cross v0 v1); x10=$(cross v1 v0); x02=$(cross v0 f2); x12=$(cross v1 f2)
  val "$L cross-imports v0->v1 v1->v0 v0->f2 v1->f2 (v0 $(build_of v0), v1 $(build_of v1), f2 $(build_of f2))" "$x01 $x10 $x02 $x12"
  check "$L v1 imported >= 3 blocks v0 produced" "$([ "$x01" -ge 3 ] && echo yes || echo no)" yes
  check "$L v0 imported >= 3 blocks v1 produced" "$([ "$x10" -ge 3 ] && echo yes || echo no)" yes
  check "$L f2 imported >= 3 blocks v0 produced" "$([ "$x02" -ge 3 ] && echo yes || echo no)" yes
  check "$L f2 imported >= 3 blocks v1 produced" "$([ "$x12" -ge 3 ] && echo yes || echo no)" yes
}
for p in "${P2P[@]}" "${RPC[@]}" "${HEALTH[@]}"; do
  (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && die "port $p in use"
done
OLD_SHA=$(s256 "$OLD"); NEW_SHA=$(s256 "$NEW")
log "mixed pair: OLD $OLDC (sha256 $OLD_SHA), NEW $NEWC (sha256 $NEW_SHA); $(uname -sm)"
check "OLD --version" "$("$OLD" --version)" "sumchain $OLDC"
check "NEW --version" "$("$NEW" --version)" "sumchain $NEWC"
check "OLD and NEW are different binaries" "$([ "$OLD_SHA" != "$NEW_SHA" ] && echo yes || echo no)" yes
[ "$FAILS" = 0 ] || die "the binaries are not the expected releases"

# ── A: the mixed network ─────────────────────────────────────────────────────
binof() { case $1 in v1) echo "$NEW" ;; *) echo "$OLD" ;; esac; }   # v0 and f2 start on OLD, v1 on NEW
for v in "${NODES[@]}"; do mkdir -p "$E/$v/data"; install_bin "$v" "$(binof "$v")"; done
for v in v0 v1; do
  mkdir -p "$E/$v/testkeys"; out=$("$E/$v/bin/sumchain" keygen --output "$E/$v/testkeys/validator.json" 2>&1); chmod 600 "$E/$v/testkeys/validator.json"
  printf -v "PUB_$v" '%s' "$(echo "$out" | sed -n 's/^Public key: //p')"; printf -v "ADDR_$v" '%s' "$(echo "$out" | sed -n 's/^Address: //p')"
  pk="PUB_$v"; log "$v fresh test validator key generated (public key ${!pk})"
done
python3 -I - "$TPL" "$E/genesis.json" "$PUB_v0" "$PUB_v1" "$ADDR_v0" "$ADDR_v1" "$(now_ms)" <<'PY'
import json, sys
src, dst, p0, p1, a0, a1, gt = sys.argv[1:8]
g = json.load(open(src)); p = dict(g["params"])
for k, v in list(p.items()):
    if k.endswith("_from_height") and isinstance(v, int) and v > 0:
        p[k] = 0
p["peer_protocol_declaration_required_from_height"] = 0
p["node_registry_update_status_unsupported_enabled_from_height"] = 0
bal = sorted(int(x) for x in g["alloc"].values())[-1] if g.get("alloc") else 10**24
out = {"chain_id": 1337, "genesis_time": int(gt), "validators": [p0, p1], "alloc": {a0: bal, a1: bal}, "params": p}
open(dst, "w").write(json.dumps(out, indent=2, sort_keys=True) + "\n")
PY
[ -s "$E/genesis.json" ] || die "genesis not written"
val "test genesis gates set" "$(python3 -I -c "import json;p=json.load(open('$E/genesis.json'))['params'];print(sorted(k+'='+str(v) for k,v in p.items() if k.endswith('_from_height') and v is not None))")"
ROOTS=()
for v in "${NODES[@]}"; do
  i=$(idx "$v"); boot=""; key=""
  [ "$v" = v0 ] || boot="bootnodes = [\"/ip4/127.0.0.1/tcp/${P2P[0]}\"$([ "$v" = f2 ] && echo ", \"/ip4/127.0.0.1/tcp/${P2P[1]}\"")]"
  [ "$v" = f2 ] || key="validator_key = \"$E/$v/testkeys/validator.json\""
  out=$("$E/$v/bin/sumchain" init --genesis "$E/genesis.json" --data-dir "$E/$v/data" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
  echo "$out" > "$E/$v/init.out"; ROOTS[$i]=$(echo "$out" | grep -oE 'root: 0x[0-9a-f]+' | head -1)
  log "$v init ($("$E/$v/bin/sumchain" --version)): ${ROOTS[$i]}"
  cat > "$E/$v/config.toml" <<CFG
# mixed-pair $v ($([ "$v" = f2 ] && echo follower || echo validator)). Loopback only.
[node]
genesis = "$E/genesis.json"
data_dir = "$E/$v/data"
$key

[consensus]
engine = "poa"

[network]
listen_addr = "/ip4/127.0.0.1/tcp/${P2P[$i]}"
$boot

[rpc]
addr = "127.0.0.1:${RPC[$i]}"

[health]
addr = "127.0.0.1:${HEALTH[$i]}"

[logging]
level = "info"
json = false
CFG
done
check "genesis state root, OLD v0 vs NEW v1" "${ROOTS[1]}" "${ROOTS[0]}"
check "genesis state root, OLD v0 vs OLD f2" "${ROOTS[2]}" "${ROOTS[0]}"
[ -n "${ROOTS[0]}" ] || die "init printed no root (see $E/v0/init.out)"
start_all
for v in "${NODES[@]}"; do wait_height "$v" 12 240 || die "$v did not reach height 12"; done
agree 10; evidence "A1 mixed (v0 OLD, v1 NEW, f2 OLD)" full
stop_node v1; sleep 3; start_node v1; wait_up v1 || die "v1 did not come back"
agree 8; evidence "A2 after restarting v1 (NEW)" partial
stop_node f2; install_bin f2 "$NEW"; start_node f2; wait_up f2 || die "f2 did not come back on NEW"
agree 8; evidence "A3 after moving f2 to NEW (v0 OLD, v1 NEW, f2 NEW)" full
stop_node v1; install_bin v1 "$OLD"; start_node v1; wait_up v1 || die "v1 did not come back on OLD"
agree 8; evidence "A4 after rolling v1 back to OLD on its database (v0 OLD, v1 OLD, f2 NEW)" partial
stop_node f2; install_bin f2 "$OLD"; start_node f2; wait_up f2 || die "f2 did not come back on OLD"
agree 6; evidence "A5 control: all OLD" full
stop_node v1; sleep 3; start_node v1; wait_up v1 || die "v1 did not come back (OLD)"
agree 6; evidence "A6 control: all OLD after restarting v1 (OLD)" partial
val "A6 control f2 peer_count (OLD-only restart)" "$(peers_of f2)"
for v in "${NODES[@]}"; do val "final $v tip" "$(head_of "$v") $(block_at "$v" "$(head_of v0)")"; done
stop_all
P=$(grep -c ' PASS ' "$E/timeline.txt"); log "== mixed pair done: $P PASS, $FAILS FAIL"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### mixed pair $(uname -m): $P PASS, $FAILS FAIL"; echo; echo "OLD \`$OLDC\` ($OLD_SHA) / NEW \`$NEWC\` ($NEW_SHA)"; echo; echo '```'; grep -E ' (FAIL|VAL [A-Z0-9]+ .*cross-imports|PASS agree_)' "$E/timeline.txt" | cut -c1-200; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
fi
exit $(( FAILS > 0 ))
