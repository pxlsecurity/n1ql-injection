#!/bin/bash
# Starts Couchbase, then creates the lab cluster, bucket, index and test documents once.
set -u
/entrypoint.sh couchbase-server &
CLI=/opt/couchbase/bin/couchbase-cli
U=Administrator
P=lab-password

until curl -s -o /dev/null http://127.0.0.1:8091/ui/index.html; do sleep 2; done
if ! $CLI server-list -c 127.0.0.1 -u $U -p $P >/dev/null 2>&1; then
  $CLI cluster-init -c 127.0.0.1 --cluster-username $U --cluster-password $P --services data,index,query \
       --cluster-ramsize 512 --cluster-index-ramsize 256 --index-storage-setting default
  $CLI bucket-create -c 127.0.0.1 -u $U -p $P --bucket shop --bucket-type couchbase --bucket-ramsize 128 --bucket-replica 0 --storage-backend couchstore --wait
  # The shop API signs in as "shopapp", which may only use the shop bucket (it is not an administrator).
  $CLI user-manage -c 127.0.0.1 -u $U -p $P --set --rbac-username shopapp --rbac-password lab-app-password \
       --roles 'bucket_full_access[shop]' --auth-domain local
  q() { curl -s -u $U:$P http://127.0.0.1:8093/query/service --data-urlencode "statement=$1" | grep -o '"status": *"[a-z]*"'; }
  until q 'CREATE PRIMARY INDEX IF NOT EXISTS ON `shop`' | grep -q success; do sleep 3; done
  q 'INSERT INTO `shop` (KEY, VALUE) VALUES
     ("product::1", {"type":"product","id":1,"name":"Aero 13","category":"laptops","price":1299}),
     ("product::2", {"type":"product","id":2,"name":"Aero 15 Pro","category":"laptops","price":1899}),
     ("product::3", {"type":"product","id":3,"name":"Tab Mini","category":"tablets","price":399}),
     ("product::4", {"type":"product","id":4,"name":"Dock USB-C","category":"accessories","price":89}),
     ("user::1", {"type":"user","username":"maria","pin":"4471","email":"maria@shop.example","role":"admin"}),
     ("user::2", {"type":"user","username":"ivo","pin":"9082","email":"ivo@shop.example","role":"customer"}),
     ("apikey::payments", {"type":"apikey","service":"payments","value":"lab_sk_7f3a9c21d4e8","note":"Тестов ключ ✓"})'
  echo "lab data loaded"
fi
wait
