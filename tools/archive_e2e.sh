#!/bin/bash
# End-to-end test of folder archives: plain / encrypted (every cipher, names hidden or readable), comment,
# recovery record + damage + repair, add / remove / compact on an encrypted archive, NTFS permissions.
# usage: tools/archive_e2e.sh <sloot.exe> <input folder> <second input folder> <work dir>
# The input folder must contain a file named tiny.txt at its top level (the listing / rm checks look for it) and
# be at least ~1 MB: the damage step flips 600 fixed bytes, more than a tiny archive's recovery record can mend.
# Any sloot build (no built-in primes since build 62).
set -u
EXE=$1; IN=$2; ADD=$3; W=$4
rm -rf "$W"; mkdir -p "$W"
fail=0
ok() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fail=1; }
same() { # same <dir a> <dir b>: identical trees (contents)
    diff -r "$1" "$2" >/dev/null 2>&1
}
name=$(basename "$IN")

echo "plain archive + comment + recovery record"
"$EXE" a --comment="hello comment" --rr=5 "$W/p.sloot" "$IN" 2>"$W/log" || bad "create: $(tail -1 "$W/log")"
"$EXE" l "$W/p.sloot" >"$W/l.txt" 2>&1
grep -q "hello comment" "$W/l.txt" && ok "comment listed" || bad "comment"
grep -q "recovery record" "$W/l.txt" && ok "recovery record listed" || bad "recovery record"
"$EXE" t "$W/p.sloot" 2>/dev/null && ok "test" || bad "test"
"$EXE" x "$W/p.sloot" "$W/px" 2>/dev/null && same "$IN" "$W/px/$name" && ok "extract" || bad "extract"

echo "damage + repair"
cp "$W/p.sloot" "$W/d.sloot"
python -c "
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read())
for i in range(2000, 2600): b[i]^=0x5A
open(p,'wb').write(b)" "$W/d.sloot"
"$EXE" x "$W/d.sloot" "$W/dx" 2>"$W/log" && same "$IN" "$W/dx/$name" && ok "extract of damaged archive (repaired in memory)" || bad "damaged extract: $(tail -1 "$W/log")"
"$EXE" repair "$W/d.sloot" 2>/dev/null && cmp -s "$W/d.sloot" "$W/p.sloot" && ok "repair restores the file" || bad "repair"
# without a recovery record: the damaged files are named and left out, the others are written and exact
"$EXE" a -p fastest "$W/n.sloot" "$IN" 2>/dev/null
python -c "
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read())
b[len(b)//3]^=0x5A
open(p,'wb').write(b)" "$W/n.sloot"
if "$EXE" x "$W/n.sloot" "$W/nx" 2>"$W/log"; then
    bad "damaged archive without a record: extract said OK"
elif ! grep -q "could not be rebuilt" "$W/log"; then
    bad "damaged archive without a record: $(tail -1 "$W/log")"
else
    wrong=0
    while IFS= read -r f; do cmp -s "$f" "$IN/${f#"$W/nx/$name/"}" || wrong=1; done < <(find "$W/nx/$name" -type f 2>/dev/null)
    [ $wrong = 0 ] && ok "damaged archive without a record: the intact files are written, the damaged ones named" || bad "a written file differs"
fi
"$EXE" comment "$W/p.sloot" "second comment" 2>/dev/null; "$EXE" l "$W/p.sloot" 2>&1 | grep -q "second comment" && ok "comment changed" || bad "comment change"
"$EXE" t "$W/p.sloot" 2>/dev/null && "$EXE" l "$W/p.sloot" 2>&1 | grep -q "recovery record" && ok "record kept after update" || bad "record after update"

for c in aes256 chacha twofish serpent camellia threefish cascade; do
    for names in hidden shown; do
        f="$W/e-$c-$names.sloot"
        opt=""; [ $names = shown ] && opt="--show-names"
        echo "encrypted $c, names $names"
        "$EXE" a -e=$c $opt --kdf=fast --password=pw1 "$f" "$IN" 2>"$W/log" || bad "create: $(tail -1 "$W/log")"
        "$EXE" x --password=pw1 "$f" "$W/x-$c-$names" 2>/dev/null && same "$IN" "$W/x-$c-$names/$name" && ok "extract" || bad "extract"
        "$EXE" x --password=nope "$f" "$W/y-$c-$names" 2>"$W/log" && bad "wrong password accepted" || ok "wrong password refused: $(tail -1 "$W/log")"
        if [ $names = shown ]; then
            SLOOT_PASSWORD= "$EXE" l "$f" </dev/null >"$W/l.txt" 2>&1 && grep -q "tiny.txt" "$W/l.txt" && ok "listing without password" || bad "listing without password"
        else
            "$EXE" l "$f" </dev/null >"$W/l.txt" 2>&1; grep -q "tiny.txt" "$W/l.txt" && bad "names readable without password" || ok "names not readable without password"
            grep -aq "tiny.txt" "$f" && bad "name in clear in the file" || ok "no clear name in the file"
        fi
    done
done

echo "encrypted add / rm / compact"
f="$W/e-aes256-hidden.sloot"
"$EXE" a --password=pw1 "$f" "$ADD" 2>"$W/log" && ok "add" || bad "add: $(tail -1 "$W/log")"
"$EXE" rm --password=pw1 "$f" "$name/tiny.txt" 2>/dev/null && ok "rm" || bad "rm"
"$EXE" compact --password=pw1 "$f" 2>/dev/null && ok "compact" || bad "compact"
rm -rf "$W/c"; "$EXE" x --password=pw1 "$f" "$W/c" 2>/dev/null || bad "extract after compact"
cp -r "$IN" "$W/ref"; rm "$W/ref/tiny.txt"
same "$W/ref" "$W/c/$name" && same "$ADD" "$W/c/$(basename "$ADD")" && ok "contents after add/rm/compact" || bad "contents after add/rm/compact"

echo "comment file, empty password, temp files"
# (case-sensitive rm is covered by the unit test archive::tests::remove_matches_case_exactly_first: Windows
# cannot hold A.txt and a.txt in one folder to archive)
mkdir -p "$W/cs"; echo other >"$W/cs/b.txt"
"$EXE" a "$W/cs.sloot" "$W/cs/b.txt" 2>"$W/log" || bad "create: $(tail -1 "$W/log")"
printf 'long comment from a file' >"$W/cm.txt"
"$EXE" comment --comment-file="$W/cm.txt" "$W/cs.sloot" 2>"$W/log" && "$EXE" l "$W/cs.sloot" 2>&1 | grep -q "long comment from a file" && ok "comment from a file" || bad "comment file: $(tail -1 "$W/log")"
"$EXE" a -e --password= "$W/emp.sloot" "$W/cs" 2>/dev/null && bad "empty password accepted" || ok "empty password refused"
[ -e "$W/emp.sloot" ] && bad "archive left behind" || ok "no archive written"
"$EXE" encrypt --new-password= "$W/e-aes256-hidden.sloot" --password=pw1 2>/dev/null && bad "empty new password accepted" || ok "empty new password refused"
echo keep >"$W/cs.sloot-compact"
"$EXE" compact "$W/cs.sloot" 2>/dev/null && [ "$(cat "$W/cs.sloot-compact")" = keep ] && ok "compact leaves other files alone" || bad "compact touched a user file"
ls "$W"/*.sloot-tmp >/dev/null 2>&1 && bad "temp files left" || ok "no temp files left"

echo "asking for encryption and not getting it is an error"
"$EXE" a --password=x "$W/np.sloot" "$IN" 2>/dev/null && bad "--password without -e made an archive" || { [ -e "$W/np.sloot" ] && bad "--password without -e left a file" || ok "--password without -e refused"; }
"$EXE" a -p fastest "$W/pl.sloot" "$ADD" 2>/dev/null; cp "$W/pl.sloot" "$W/pl.before"
"$EXE" a -e --password=x "$W/pl.sloot" "$IN" 2>/dev/null && bad "-e on an unencrypted archive added files" || { cmp -s "$W/pl.sloot" "$W/pl.before" && ok "-e on an unencrypted archive refused, archive unchanged" || bad "archive changed"; }

echo "adding files keeps the archive's own settings"
# (exp 180: "a" without -p on a normal archive coded the new files as high and lost them on the next open)
addname=$(basename "$ADD")
"$EXE" a -p normal "$W/add.sloot" "$IN" 2>/dev/null || bad "create normal"
"$EXE" a "$W/add.sloot" "$ADD" 2>"$W/log" && ok "add without -p" || bad "add without -p: $(tail -1 "$W/log")"
"$EXE" t "$W/add.sloot" >/dev/null 2>"$W/log" && ! grep -q "damaged" "$W/log" && ok "test after adding" || bad "test after adding: $(tail -1 "$W/log")"
"$EXE" l "$W/add.sloot" 2>/dev/null | grep -q "$addname/" && ok "added files listed" || bad "added files lost"
"$EXE" a -p ultra "$W/add.sloot" "$ADD" 2>/dev/null && bad "add with another profile accepted" || ok "add with another profile refused"

echo "permissions"
"$EXE" a --acl "$W/acl.sloot" "$IN" 2>/dev/null && "$EXE" l "$W/acl.sloot" 2>&1 | grep -q "permission sets" && ok "permissions stored" || bad "permissions stored"
"$EXE" x --acl "$W/acl.sloot" "$W/aclx" 2>"$W/log" && same "$IN" "$W/aclx/$name" && ok "extract with permissions" || bad "extract with permissions: $(tail -1 "$W/log")"

echo "self-extracting"
"$EXE" a --sfx --password=pw2 -e --kdf=fast "$W/s.exe" "$IN" 2>/dev/null && ok "sfx created" || bad "sfx created"
"$EXE" x --password=pw2 "$W/s.exe" "$W/sx" 2>/dev/null && same "$IN" "$W/sx/$name" && ok "x on sfx" || bad "x on sfx"
mkdir -p "$W/run" && cp "$W/s.exe" "$W/run/" && (cd "$W/run" && SLOOT_PASSWORD=pw2 ./s.exe </dev/null >/dev/null 2>&1) && same "$IN" "$W/run/$name" && ok "running the sfx unpacks" || bad "running the sfx"
"$EXE" a "$W/s.exe" "$ADD" 2>/dev/null && bad "sfx changed" || ok "sfx refuses changes"

echo "unpack safety"
echo keep > "$W/afile"
"$EXE" x "$W/add.sloot" "$W/afile" 2>"$W/log" && bad "unpacked into a file" || { grep -q "give a folder" "$W/log" && [ "$(cat "$W/afile")" = keep ] && ok "a file as the destination is refused" || bad "file as destination: $(tail -1 "$W/log")"; }
mkdir -p "$W/self/src" && echo older > "$W/self/src/c.sloot"
"$EXE" a "$W/self/new.sloot" "$W/self/src" 2>/dev/null && mv "$W/self/new.sloot" "$W/self/src/c.sloot"
"$EXE" x --overwrite=always "$W/self/src/c.sloot" "$W/self" 2>"$W/log" && bad "archive unpacked over itself" || { "$EXE" t "$W/self/src/c.sloot" >/dev/null 2>&1 && grep -q "not written over" "$W/log" && ok "an archive is not written over by its own contents" || bad "archive written over: $(tail -1 "$W/log")"; }

echo "files already there"
"$EXE" x "$W/add.sloot" "$W/twice" 2>/dev/null && ok "first unpack" || bad "first unpack"
"$EXE" x "$W/add.sloot" "$W/twice" </dev/null 2>"$W/log" && bad "files written over without being told" || { grep -q "overwrite=" "$W/log" && ok "without a terminal to ask, unpacking over files stops" || bad "over files: $(tail -1 "$W/log")"; }
"$EXE" x --overwrite=skip "$W/add.sloot" "$W/twice" 2>"$W/log" && grep -q "left as they are" "$W/log" && ok "--overwrite=skip" || bad "--overwrite=skip: $(tail -1 "$W/log")"
"$EXE" x --overwrite=always "$W/add.sloot" "$W/twice" 2>/dev/null && same "$IN" "$W/twice/$name" && ok "--overwrite=always" || bad "--overwrite=always"

echo "split archive"
"$EXE" a -p fastest --volume=64K "$W/v.sloot" "$IN" 2>/dev/null && [ -f "$W/v.part1.sloot" ] && [ ! -f "$W/v.sloot" ] && ok "split into parts" || bad "split into parts"
"$EXE" t "$W/v.sloot" 2>/dev/null && ok "test by the archive's name" || bad "test split"
"$EXE" x "$W/v.part2.sloot" "$W/vx" 2>/dev/null && same "$IN" "$W/vx/$name" && ok "extract from any part" || bad "extract split"
"$EXE" rm "$W/v.sloot" "$name/tiny.txt" 2>/dev/null && bad "a split archive was changed" || ok "a split archive is not changed"

[ $fail = 0 ] && echo "ALL OK" || echo "SOME FAILED"
exit $fail
