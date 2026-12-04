#!/bin/bash
S=${1:?usage: archive_recrypt_e2e.sh <sloot.exe> <work dir>}
W=${2:?work dir}
rm -rf $W; mkdir -p $W/src/sub $W/src/empty; cd $W
head -c 300000 /dev/urandom > src/rand.bin
head -c 100000 /dev/urandom > src/sub/r2.bin
for i in $(seq 1 3000); do echo "line $i hello world $((i*7919%1000))"; done > src/text.txt
cp src/text.txt src/sub/text2.txt
sum() { (cd $1 && find . -type f | sort | xargs sha256sum); }
sum src > ref.txt
fail=0
ok() { if [ $? -eq 0 ]; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
check() { # archive pw
  export SLOOT_PASSWORD=$2
  $S t $1 >/dev/null 2>&1; ok "t $3"
  rm -rf out; $S x $1 out >/dev/null 2>&1
  [ "$(sum out/src)" == "$(cat ref.txt)" ]; ok "bytes $3"
  unset SLOOT_PASSWORD
}
mk() { rm -f a.sloot*; $S a -p medium "$@" a.sloot src >/dev/null 2>&1; }
# rr
mk --comment=hello; check a.sloot "" plain
$S rr a.sloot 3 2>&1; check a.sloot "" rr3
$S rr a.sloot 5 2>&1; check a.sloot "" rr5
$S l a.sloot | grep -q "recovery record: 5.0"; ok rr-list5
$S l a.sloot | grep -q hello; ok comment-kept
cp a.sloot a.keep
python - <<'PY'
import random
d=bytearray(open('a.sloot','rb').read())
for _ in range(5):
    d[random.randrange(30,len(d)//2)]^=0xFF
open('a.sloot','wb').write(d)
PY
$S repair a.sloot 2>&1 | tail -1; check a.sloot "" repaired
cmp a.sloot a.keep; ok repair-identical
$S rr a.sloot 0; check a.sloot "" rr0
$S l a.sloot | grep -q "recovery record"; [ $? -ne 0 ]; ok rr-gone
$S rr a.sloot 2>&1 | tail -1
# encrypt
for c in aes256 chacha twofish serpent camellia threefish cascade; do
  mk --rr=2; export SLOOT_PASSWORD=pw1
  $S encrypt -e=$c --kdf=fast a.sloot 2>&1 | tail -1
  unset SLOOT_PASSWORD
  check a.sloot pw1 enc-$c
  SLOOT_PASSWORD=pw1 $S l a.sloot | grep -q "recovery record: 2.0"; ok rr-kept-$c
  SLOOT_PASSWORD=bad $S t a.sloot >/dev/null 2>&1; [ $? -ne 0 ]; ok wrongpw-$c
  SLOOT_PASSWORD=pw1 $S decrypt a.sloot 2>&1 | tail -1
  check a.sloot "" dec-$c
  $S l a.sloot | grep -q "encrypted:"; [ $? -ne 0 ]; ok plain-again-$c
done
# show-names + comment + roundtrip + change password
mk --comment=hello
SLOOT_PASSWORD=p1 $S encrypt --show-names --kdf=fast a.sloot 2>&1|tail -1
$S l a.sloot | grep -q text.txt; ok names-visible-nopw
SLOOT_PASSWORD=p1 $S encrypt --new-password=p2 a.sloot 2>&1|tail -1
check a.sloot p2 newpw
SLOOT_PASSWORD=p1 $S t a.sloot >/dev/null 2>&1; [ $? -ne 0 ]; ok oldpw-fails
SLOOT_PASSWORD=p2 $S l a.sloot | grep -q hello; ok comment-after-chpw
SLOOT_PASSWORD=p2 $S decrypt a.sloot 2>&1|tail -1; check a.sloot "" dec2
SLOOT_PASSWORD=p3 $S encrypt --kdf=fast a.sloot 2>&1|tail -1; check a.sloot p3 enc3
# rr on an encrypted archive: adding needs no password; a wrong password, or removing without one, is refused
for names in "" --show-names; do
  mk; SLOOT_PASSWORD=pw1 $S encrypt -e=aes256 --kdf=fast $names a.sloot >/dev/null 2>&1
  $S rr a.sloot 3 </dev/null >/dev/null 2>&1; ok "rr-add-without-pw$names"
  cp a.sloot b.sloot
  SLOOT_PASSWORD=bad $S rr a.sloot 4 >/dev/null 2>&1; [ $? -ne 0 ] && cmp -s a.sloot b.sloot; ok "rr-wrong-pw-refused$names"
  $S rr a.sloot 0 </dev/null >/dev/null 2>&1; [ $? -ne 0 ] && cmp -s a.sloot b.sloot; ok "rr-remove-needs-pw$names"
  SLOOT_PASSWORD=pw1 $S rr a.sloot 0 >/dev/null 2>&1; ok "rr-remove-with-pw$names"
  check a.sloot pw1 "rr-enc$names"
done
# errors / atomic
SLOOT_PASSWORD=x $S decrypt a.sloot 2>&1 | head -1; cp a.sloot b.sloot; SLOOT_PASSWORD=zz $S decrypt b.sloot 2>&1|head -1; cmp a.sloot b.sloot; ok unchanged-after-wrongpw
ls | grep tmp; [ $? -ne 0 ]; ok no-tmp-left
# sfx
mk --sfx; $S rr a.sloot 3 2>&1|head -1; $S encrypt a.sloot 2>&1|head -1
[ $fail = 0 ] && echo ALL OK || echo FAILED
