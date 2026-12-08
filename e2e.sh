#!/bin/sh
set -e
E=/tmp/chaine2e
rm -rf $E; mkdir -p $E
SYNC=/tmp/secstoresync
APP=/tmp/secstoreapp
NODE=/tmp/9mint

# two device keys ("machines")
$SYNC keygen -out $E/dev1.key 2>$E/dev1.pub
$SYNC keygen -out $E/dev2.key 2>$E/dev2.pub
PUB1=$(grep "^pub " $E/dev1.pub | sed "s/^pub //")
echo "dev1 pub: $PUB1"

# chain home with the device enrolled at genesis
$NODE init --home $E/node >/dev/null
python3 - "$E" "$PUB1" <<'EOF'
import json, sys, os
e, pub = sys.argv[1], sys.argv[2]
p = os.path.join(e, "node/config/genesis.json")
g = json.load(open(p))
g["app_state"] = {"devices": [pub]}
json.dump(g, open(p, "w"), indent=2)
print("genesis app_state set")
EOF

cp $E/node/config/genesis.json $E/genesis-seen.json

# start app + node detached
setsid -f $APP -addr tcp://127.0.0.1:26658 -home $E/appdb </dev/null >>$E/app.log 2>&1
setsid -f $NODE node --home $E/node --proxy_app tcp://127.0.0.1:26658 --rpc.laddr tcp://127.0.0.1:26657 --p2p.laddr tcp://127.0.0.1:26656 --consensus.create_empty_blocks=false </dev/null >>$E/node.log 2>&1
echo "waiting for node RPC..."
for i in $(seq 1 30); do
  if curl -s http://127.0.0.1:26657/status >/dev/null 2>&1; then echo "rpc up after ${i}s"; break; fi
  sleep 1
done
curl -s http://127.0.0.1:26657/status | head -c 300; echo

# a fake secstore blob (opaque ciphertext)
printf 'SC2\0fake-ciphertext-v1' > $E/blob1.bin
printf 'SC2\0fake-ciphertext-v2' > $E/blob2.bin

echo "== push rev1 from dev1 =="
$SYNC push -rpc http://127.0.0.1:26657 -key $E/dev1.key -user alice -name factotum -file $E/blob1.bin -epoch 2 -revision 1
echo "== pull on 'another machine' =="
$SYNC pull -rpc http://127.0.0.1:26657 -user alice -name factotum -out $E/pulled1.bin
cmp $E/blob1.bin $E/pulled1.bin && echo "PULL MATCHES"

echo "== stale push must fail =="
if $SYNC push -rpc http://127.0.0.1:26657 -key $E/dev1.key -user alice -name factotum -file $E/blob2.bin -epoch 2 -revision 1 2>$E/stale.err; then
  echo "UNEXPECTED: stale push accepted"; exit 1
else
  echo "stale rejected: $(cat $E/stale.err)"
fi

echo "== unenrolled dev2 push must fail =="
PUB2=$(grep "^pub " $E/dev2.pub | sed "s/^pub //")
if $SYNC push -rpc http://127.0.0.1:26657 -key $E/dev2.key -user alice -name factotum -file $E/blob2.bin -epoch 2 -revision 2 2>$E/dev2.err; then
  echo "UNEXPECTED: dev2 accepted"; exit 1
else
  echo "dev2 rejected: $(cat $E/dev2.err)"
fi

echo "== push rev2 =="
$SYNC push -rpc http://127.0.0.1:26657 -key $E/dev1.key -user alice -name factotum -file $E/blob2.bin -epoch 2 -revision 2
$SYNC pull -rpc http://127.0.0.1:26657 -user alice -name factotum -out $E/pulled2.bin
cmp $E/blob2.bin $E/pulled2.bin && echo "PULL2 MATCHES"
$SYNC list -rpc http://127.0.0.1:26657 -user alice
echo "E2E OK"
