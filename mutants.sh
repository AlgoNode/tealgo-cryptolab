#!/usr/bin/env bash
# Usage: TEALGO_ALGOD=/some/dir/algod ./mutants.sh [package ...]
# Break one function of the packages of CryptoLab at a time, of all of them
# without an argument. TestLibrary in ledger must complain about that function by
# name for each copy. Every condition of an Assert and of a returned bool is
# taken out once. STDLIB_JOBS copies run at a time, 3 by default.
#
# Some checks can go and the call still fails, at a later check or an instruction
# that refuses the same input. The test asks for the text of the check, so these
# copies are noticed too. They print "refused by another check", and a comment
# here says which. They make the package no weaker, only the failure less clear.
set -euo pipefail
export TEALGO_FALLBACK=refuse
cd "$(dirname "$0")"
: "${TEALGO_ALGOD:?name an algod program}"
export GOAVM_ROOT=$PWD
out=$(mktemp -d "${TMPDIR:?use a private scratch directory}/cryptolab.XXXXXXXX")
export out
trap 'rm -rf -- "$out"' EXIT
go -C ledger test -c -o "$out/check" .

packages=(chaintree commitment field31 hashchain hashsig hybrid ivrf kdf lottery merkle polynomial pqauth reedsolomon sampler sortedset transparency)
# A copy is a module of its own, with the packages and the contracts of the test.
tree=(go.mod testdata/library "${packages[@]}")
place() { echo "$1/$1.go"; }
# shellcheck source=broken.sh
source ./broken.sh
for package in "${packages[@]}"; do
  label=$package.none
  add "$package" "$(<"$(place "$package")")" # control, the unchanged library
done
# package.Function, conditions. Each one is always true in one copy.
without() {
  local name=$1 condition
  shift
  for condition; do broken "$name" "$condition" true; done
}

# An opening of a chain. Other slots are also refused by slot-1 and by merkle.Root.
without chaintree.Verify 'slot > 0' 'slot <= Slots' 'len(link) == 32' 'len(path) == 384'
broken chaintree.Verify 'merkle.Root(x, (slot-1)/8, path) == root' 'len(merkle.Root(x, (slot-1)/8, path)) == len(root)'
broken chaintree.Verify 'slot > 0' 'slot > 1'
broken chaintree.Verify 'slot <= Slots' 'slot < Slots'
broken chaintree.Verify '(slot-1)%8 + 1' '(slot - 1) % 8'
broken chaintree.Verify '(slot-1)%8 + 1' '(slot-1)%8 + 2'
broken chaintree.Verify '(slot-1)%8 + 1' 'slot%8 + 1'
broken chaintree.Verify '(slot-1)%8 + 1' '(slot-1)%4 + 1'
broken chaintree.Verify '(slot-1)/8' 'slot/8'
broken chaintree.Verify '(slot-1)/8' '(slot-1)%8'
broken chaintree.Verify '"00000003"' '"00000004"'
broken chaintree.Verify 'FromHex("00000003")+x' 'x'
broken chaintree.Verify 'FromHex("00000003")+x' 'x+FromHex("00000003")'

# Commitments
without commitment.Digest 'len(context) == 32' 'len(salt) == 32' 'len(value) <= 1024'
broken commitment.Digest 'len(value) <= 1024' 'len(value) < 1024'
broken commitment.Digest 'commit/v1' 'commit/v2'
broken commitment.Digest 'context+salt+' 'salt+context+'
broken commitment.Digest '+context+salt' '+salt'
broken commitment.Digest '+context+salt' '+context'
broken commitment.Digest 'Itob(len(value))+' ''
broken commitment.Digest '+value)' ')'
without commitment.Verify 'len(expected) == 32' 'Digest(context, salt, value) == expected'
broken commitment.Verify 'Digest(context, salt, value)' 'Digest(salt, context, value)'

# The field
for f in Add Sub Mul; do broken "field31.$f" 'a < P' true; broken "field31.$f" 'b < P' true; done
broken field31.Add 'a < P' 'a <= P'
broken field31.Add 'b < P' 'b <= P'
broken field31.Add '(a + b) % P' 'a + b'
broken field31.Sub 'a < P' 'a <= P'
broken field31.Sub 'b < P' 'b <= P'
broken field31.Sub '(a + P - b)' '(a - b)'
broken field31.Sub '(a + P - b) % P' 'a + P - b'
broken field31.Sub 'a + P - b' 'b + P - a'
broken field31.Mul 'a < P' 'a <= P'
broken field31.Mul 'b < P' 'b <= P'
broken field31.Mul 'a * b % P' 'a * b'
without field31.Power 'a < P'
broken field31.Power 'a < P' 'a <= P'
broken field31.Power 'n == 0' false
broken field31.Power 'return 1' 'return 0'
broken field31.Power 'Itob(n), Itob(P)' 'Itob(n), Itob(P-1)'
broken field31.Power 'Itob(a), Itob(n)' 'Itob(n), Itob(a)'
without field31.Inv 'a > 0' 'a < P'
broken field31.Inv 'a < P' 'a <= P'
broken field31.Inv '7ffffffd' '7ffffffe'
broken field31.Div 'Mul(a, Inv(b))' 'Mul(b, Inv(a))'
broken field31.Div 'Mul(a, Inv(b))' 'a * Inv(b) % P'
broken field31.Div 'Mul(a, Inv(b))' 'Mul(a, Power(b, P-2))'

# The linear chain
without hashchain.Advance 'len(link) == 32' 'steps > 0' 'steps <= MaxSteps'
broken hashchain.Advance 'steps <= MaxSteps' 'steps < MaxSteps'
broken hashchain.Advance 'steps > 0' 'steps > 1'
broken hashchain.Advance 'i < steps' 'i < steps+1'
broken hashchain.Advance 'i := 0' 'i := 1'
broken hashchain.Advance 'Hash(sha256, x)' 'Hash(sha512_256, x)'
without hashchain.Verify 'len(anchor) == 32' 'Advance(link, steps) == anchor'
broken hashchain.Verify 'Advance(link, steps)' 'Advance(link, steps+1)'

# LMS signatures. A longer message would not fit into the 4,096 bytes of one
# value together with what is hashed before it. The same holds in ivrf and kdf.
widths=('len(pk) == 56' 'len(sig) == 2508' 'len(message) <= 4042')
without hashsig.Steps10 "${widths[@]}"
broken hashsig.Steps10 'len(message) <= 4042' 'len(message) < 4042'
broken hashsig.Steps10 'Extract(pk, 8, 16)' 'Extract(pk, 24, 16)'
broken hashsig.Steps10 'Extract(sig, 0, 4)' 'Extract(sig, 4, 4)'
broken hashsig.Steps10 'sum + 45' 'sum + 44'
broken hashsig.Steps10 ' - (sum >> 8)' ''
broken hashsig.Steps10 ' - ((sum >> 4) & 15)' ''
broken hashsig.Steps10 ' - (sum & 15)' ''
broken hashsig.Steps10 'sum := 960' 'sum := 900' checksum
without hashsig.Verify10 "${widths[@]}" 'Extract(pk, 0, 8) == FromHex("0000000600000003")' 'ExtractUint32(sig, 4) == 3' 'ExtractUint32(sig, 2184) == 6' 'q < 1024' 'node == Extract(pk, 24, 32)'
broken hashsig.Verify10 'len(message) <= 4042' 'len(message) < 4042'
broken hashsig.Verify10 'Extract(pk, 0, 8) == FromHex("0000000600000003")' 'Extract(pk, 0, 4) == FromHex("00000006")'
broken hashsig.Verify10 'Extract(pk, 0, 8) == FromHex("0000000600000003")' 'Extract(pk, 4, 4) == FromHex("00000003")'
broken hashsig.Verify10 'q < 1024' 'q <= 1024'
broken hashsig.Verify10 'q < 1024' 'q < 1023'
broken hashsig.Verify10 'id := Extract(pk, 8, 16)' 'id := Extract(pk, 24, 16)'
broken hashsig.Verify10 'candidate(id+Extract(sig, 0, 4)' 'candidate(id+FromHex("00000000")'
broken hashsig.Verify10 'r := q + 1024' 'r := q + 1025'
broken hashsig.Verify10 'r := q + 1024' 'r := q'
broken hashsig.Verify10 'id+Extract(Itob(r), 4, 4)' 'id+Extract(Itob(q), 4, 4)'
broken hashsig.Verify10 'Hash(sha256, id+' 'Hash(sha256, '
broken hashsig.Verify10 '8282' '8383'
broken hashsig.Verify10 '8383' '8282'
broken hashsig.Verify10 'range 10' 'range 9'
broken hashsig.Verify10 '2188+32*i' '2188+0*i'
broken hashsig.Verify10 '2188+32*i' '2184+32*i'
broken hashsig.Verify10 'parent := id + ' 'parent := '
broken hashsig.Verify10 'Itob(r/2)' 'Itob(r)'
broken hashsig.Verify10 'r%2 == 0' 'r%2 == 1'
broken hashsig.Verify10 'parent+node+sibling' 'parent+sibling+node'
broken hashsig.Verify10 'parent+sibling+node' 'parent+node+sibling'
broken hashsig.Verify10 'r /= 2' ''
# The digest and its checksum
broken hashsig.Verify10 '8181' '8080' checksum
broken hashsig.Verify10 'prefix+FromHex' 'FromHex' checksum
broken hashsig.Verify10 '+Extract(sig, 8, 32)' '' checksum
broken hashsig.Verify10 'Extract(sig, 8, 32)' 'Extract(sig, 40, 32)' checksum
broken hashsig.Verify10 '+message' '' checksum
broken hashsig.Verify10 'sum := 960' 'sum := 961' checksum
broken hashsig.Verify10 'range 32' 'range 31' checksum
broken hashsig.Verify10 ' - (v >> 4)' '' checksum
broken hashsig.Verify10 ' - (v & 15)' '' checksum
# The 67 chains. Without the checksum anyone could lengthen a chain.
broken hashsig.Verify10 'sum<<4' 'sum' candidate
broken hashsig.Verify10 'Extract(Itob(sum<<4), 6, 2)' 'Extract(Itob(0*sum), 6, 2)' candidate
broken hashsig.Verify10 '8080' '8181' candidate
broken hashsig.Verify10 'range 67' 'range 64' candidate
broken hashsig.Verify10 'range 67' 'range 66' candidate
broken hashsig.Verify10 'i/2' 'i%32' candidate
broken hashsig.Verify10 '(1 - i%2)' '(i % 2)' candidate
broken hashsig.Verify10 '* 4)) & 15' '* 4)) & 7' candidate
broken hashsig.Verify10 '* 4)) & 15' '* 4))' candidate
broken hashsig.Verify10 'base := prefix + Extract(Itob(i), 6, 2)' 'base := prefix + FromHex("0000")' candidate
broken hashsig.Verify10 'base := prefix + ' 'base := ' candidate
broken hashsig.Verify10 '40+32*i' '40' candidate
broken hashsig.Verify10 '40+32*i' '8+32*i' candidate
broken hashsig.Verify10 'all += x' 'all += Extract(sig, 40+32*i, 32)' candidate
broken hashsig.Verify10 'if d == 0 {' 'if d <= 1 {' candidate
for d in {1..14}; do
  broken hashsig.Verify10 "if d <= $d {" "if d < $d {" candidate
done
for step in 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e; do
  broken hashsig.Verify10 "base+FromHex(\"$step\")" 'base+FromHex("0f")' candidate
done

# Two signatures for one action. Both instructions fail for a key or signature
# of another width, and a pair of another width is no hash.
without hybrid.Action65 'len(pair) == 32' 'len(digest) == 32' 'len(key) == 1952' 'len(sig) == 3309' 'len(edKey) == 32' 'len(edSig) == 64' \
  'Hash(sha256, key+edKey) == pair' 'VerifyEd25519Bare(domain+payload, edSig, edKey)' 'VerifyMLDSA(MLDSA65, payload, sig, key, domain)'
broken hybrid.Action65 'edKey) && VerifyMLDSA' 'edKey) || VerifyMLDSA'
broken hybrid.Action65 'key+edKey' 'key'
broken hybrid.Action65 'key+edKey' 'edKey'
broken hybrid.Action65 'key+edKey' 'edKey+key'
broken hybrid.Action65 'global.GenesisHash' 'ZeroBytes(32)'
broken hybrid.Action65 'Itob(app.ID)' 'ZeroBytes(8)'
broken hybrid.Action65 'AddressBytes(txn.Sender)' 'ZeroBytes(32)'
broken hybrid.Action65 'AddressBytes(txn.Sender)' 'AddressBytes(app.Address)'
broken hybrid.Action65 'Itob(nonce)' 'ZeroBytes(8)'
broken hybrid.Action65 '+ pair +' '+'
broken hybrid.Action65 '+ digest' ''
broken hybrid.Action65 'hybrid/v1' 'pay/v1'
broken hybrid.Action65 'domain+payload' 'payload'
broken hybrid.Action65 'key, domain)' 'key, ZeroBytes(0))'

# The table. Other slots are also refused by merkle.Root.
without ivrf.Verify20 'len(key) == 48' 'len(proof) == 656' 'slot < slots' 'len(message) <= 4012'
broken ivrf.Verify20 'merkle.Root(leaf, slot, Extract(proof, 16, 640)) == Extract(key, 16, 32)' 'len(leaf) == 32'
broken ivrf.Verify20 'slot < slots' 'slot <= slots'
broken ivrf.Verify20 'slot < slots' 'slot < slots-1'
broken ivrf.Verify20 'len(message) <= 4012' 'len(message) < 4012'
broken ivrf.Verify20 'Extract(proof, 0, 16)' 'Extract(proof, 16, 16)'
broken ivrf.Verify20 'Itob(slot), 4, 4' 'Itob(slot), 0, 4'
broken ivrf.Verify20 'Extract(key, 0, 16) + ix + secret' 'ix + secret'
broken ivrf.Verify20 'Extract(key, 0, 16) + ix + secret' 'Extract(key, 0, 16) + secret'
broken ivrf.Verify20 'Extract(key, 0, 16) + ix + secret' 'Extract(key, 0, 16) + ix'
broken ivrf.Verify20 'merkle.Leaf(' 'Hash(sha256, '
broken ivrf.Verify20 'leaf, slot,' 'leaf, slot^1,'
broken ivrf.Verify20 'Extract(proof, 16, 640)' 'Extract(proof, 0, 640)'
broken ivrf.Verify20 '00000006' '00000005'
broken ivrf.Verify20 '+key+ix' '+ix'
broken ivrf.Verify20 'key+ix+' 'key+'
broken ivrf.Verify20 '00000001' '00000002'
broken ivrf.Verify20 '+secret+Itob' '+Itob'
broken ivrf.Verify20 '+Itob(len(message))' ''
broken ivrf.Verify20 '+message)' ')'

# HMAC and HKDF
without kdf.HMAC 'len(message) <= 4032'
broken kdf.HMAC 'len(message) <= 4032' 'len(message) < 4032'
broken kdf.HMAC 'len(key) > 64' 'len(key) >= 64'
broken kdf.HMAC 'len(key) > 64' 'len(key) > 65'
broken kdf.HMAC 'key = Hash(sha256, key)' 'key = Extract(key, 0, 64)'
broken kdf.HMAC 'key + ZeroBytes(64-len(key))' 'ZeroBytes(64-len(key)) + key'
broken kdf.HMAC '"36' '"37'
broken kdf.HMAC '36"' '37"'
broken kdf.HMAC '"5c' '"5d'
broken kdf.HMAC '5c"' '5d"'
broken kdf.HMAC '+message' ''
broken kdf.HMAC '+inner' '+Hash(sha256, inner)'
broken kdf.ExtractKey 'HMAC(salt, ikm)' 'HMAC(ikm, salt)'
without kdf.Expand 'len(prk) == 32' 'len(info) <= 3999' 'size > 0' 'size <= 128'
broken kdf.Expand 'len(info) <= 3999' 'len(info) < 3999'
broken kdf.Expand 'size > 0' 'size > 1'
broken kdf.Expand 'size <= 128' 'size < 128'
broken kdf.Expand 'size <= 128' 'size <= 129'
broken kdf.Expand '(size+31)/32' 'size/32'
broken kdf.Expand 'i := 1' 'i := 0'
broken kdf.Expand 'HMAC(prk, block+info' 'HMAC(prk, info'
broken kdf.Expand 'block+info' 'block'
broken kdf.Expand '+Extract(Itob(i), 7, 1)' ''
broken kdf.Expand 'Itob(i), 7, 1' 'Itob(i), 6, 1'
broken kdf.Expand 'out += block' 'out = block + out'
broken kdf.HKDF 'ExtractKey(salt, ikm)' 'ExtractKey(ikm, salt)'
broken kdf.HKDF 'ExtractKey(salt, ikm), info' 'ExtractKey(salt, ikm), salt'

# The lottery. The reads of the local state fail too for an account that has
# not joined, and Block fails for a round that is not before the first valid one.
broken lottery.Configure 'Assert(!first.Exists(), "already configured")' ''
without lottery.Configure 'den > 0' 'num <= den' 'firstRound > global.Round+Lead' 'slots > 0' 'slots <= 1<<64-1-firstRound'
broken lottery.Configure 'firstRound > global.Round+Lead' 'firstRound >= global.Round+Lead'
broken lottery.Configure 'firstRound > global.Round+Lead' 'firstRound > global.Round'
broken lottery.Configure 'num <= den' 'num < den'
broken lottery.Configure '64-1-firstRound' '64-1-firstRound+1'
broken lottery.Configure 'first = firstRound' 'first = firstRound + 1'
broken lottery.Configure 'count = slots' 'count = slots - 1'
broken lottery.Configure 'numerator = num' 'numerator = den'
broken lottery.Configure 'denominator = den' 'denominator = num'
without lottery.Join 'global.Round <= first-Lead' '!head.Exists(who)'
broken lottery.Join 'global.Round <= first-Lead' 'global.Round < first-Lead'
broken lottery.Join 'global.Round <= first-Lead' 'global.Round <= first'
broken lottery.Join 'head[who] = Encode(commitment)' 'head[who] = ZeroBytes(32)'
broken lottery.Join 'anchor[who] = Encode(commitment)' 'anchor[who] = ZeroBytes(32)'
broken lottery.Join 'last[who] = 0' 'last[who] = 1'
without lottery.Wins 'den > 0' 'num <= den'
broken lottery.Wins 'num <= den' 'num < den'
broken lottery.Wins 'high < num' 'high <= num'
broken lottery.Wins 'high, _ :=' '_, high :='
broken lottery.Wins 'MulWide(score, den)' 'MulWide(score, num)'
for each in Reveal Forfeit; do
  for check in 'OptedIn(who, app.ID)' 'head.Exists(who)' 'slot > previous' 'slot <= count' 'gap <= MaxGap' 'round < txn.FirstValid' 'x == anchor[who]'; do
    broken "lottery.$each" "$check" true advance
  done
  broken "lottery.$each" 'slot > previous' 'slot >= previous' advance
  broken "lottery.$each" 'slot <= count' 'slot < count' advance
  broken "lottery.$each" 'gap <= MaxGap' 'gap < MaxGap' advance
  broken "lottery.$each" 'round < txn' 'round <= txn' advance
  broken "lottery.$each" 'FirstValid' 'LastValid' advance
  broken "lottery.$each" 'first + (slot - 1)' 'first + slot' advance
  broken "lottery.$each" 'range gap' 'range gap-1' advance
  broken "lottery.$each" 'anchor[who] = link' 'anchor[who] = x' advance
  broken "lottery.$each" 'last[who] = slot' 'last[who] = previous + 1' advance
done
broken lottery.Forfeit 'advance(slot, Encode(proof))' 'slot + len(Encode(proof))'
broken lottery.Reveal 'advance(slot, link)' 'first+slot-1'
broken lottery.Reveal 'return round' 'return round - 1' advance
broken lottery.Reveal 'outcome(slot, link,' 'outcome(slot+1, link,'
without lottery.RevealTree 'OptedIn(who, app.ID)' 'head.Exists(who)' 'slot > last[who]' 'slot <= count' 'round < txn.FirstValid'
broken lottery.RevealTree 'chaintree.Verify(head[who], slot, link, path)' 'chaintree.Verify(head[who], slot, link, path) || true'
broken lottery.RevealTree 'slot > last[who]' 'slot >= last[who]'
broken lottery.RevealTree 'slot <= count' 'slot < count'
broken lottery.RevealTree 'round < txn' 'round <= txn'
broken lottery.RevealTree 'first + (slot - 1)' 'first + slot'
broken lottery.RevealTree 'last[who] = slot' 'last[who] = last[who] + 1'
broken lottery.RevealTree 'last[who] = slot' ''
for each in Reveal RevealTree; do
  broken "lottery.$each" 'lottery/v1' 'lottery/v2' outcome
  broken "lottery.$each" 'global.GenesisHash' 'ZeroBytes(32)' outcome
  broken "lottery.$each" 'Itob(app.ID)' 'ZeroBytes(8)' outcome
  broken "lottery.$each" 'AddressBytes(who)' 'ZeroBytes(32)' outcome
  broken "lottery.$each" '+head[who]' '' outcome
  broken "lottery.$each" 'Itob(slot)+' '' outcome
  broken "lottery.$each" 'Itob(round)+' '' outcome
  broken "lottery.$each" 'seed+link' 'ZeroBytes(len(seed))+link' outcome
  broken "lottery.$each" 'seed+link' 'seed' outcome
  broken "lottery.$each" 'Block(round, ' 'Block(round-1, ' outcome
  broken "lottery.$each" 'draw, 0' 'draw, 8' outcome
  broken "lottery.$each" 'numerator, denominator' 'denominator, denominator' outcome
done

# Paths. Root also refuses the path of a depth above 20. Each of the 20 steps has its own bit, place and two hashes.
broken merkle.Leaf '00000004' '00000005'
broken merkle.Leaf 'FromHex("00000004")+' ''
broken merkle.Leaf 'FromHex("00000004")+value' 'value+FromHex("00000004")'
without merkle.Root 'len(node) == 32' 'index < (1<<(n/32))' 'n == 256 || n == 384 || n == 512'
broken merkle.Root 'n == 256 || n' 'n'
broken merkle.Root 'n == 384 || ' ''
broken merkle.Root ' || n == 512' ''
broken merkle.Root 'n != 640' 'n < 640'
broken merkle.Root 'index < (1<<(n/32))' 'index <= (1<<(n/32))'
broken merkle.Root 'index < (1<<(n/32))' 'index < 1048576'
for i in {0..19}; do
  broken merkle.Root "GetBit(index, $i) == 0" "GetBit(index, $i) == 1"
  broken merkle.Root "GetBit(index, $i) == 0" "GetBit(index, $(((i + 1) % 20))) == 0"
  broken merkle.Root "node+Extract(path, $((32 * i)), 32)" "node+Extract(path, $((32 * ((i + 1) % 8))), 32)"
  broken merkle.Root "Extract(path, $((32 * i)), 32)+node" "Extract(path, $((32 * ((i + 1) % 8))), 32)+node"
  broken merkle.Root "FromHex(\"00000005\")+node+Extract(path, $((32 * i)), 32)" "FromHex(\"00000004\")+node+Extract(path, $((32 * i)), 32)"
  broken merkle.Root "FromHex(\"00000005\")+Extract(path, $((32 * i)), 32)" "FromHex(\"00000004\")+Extract(path, $((32 * i)), 32)"
done
for n in 256 384 512; do broken merkle.Root "if n == $n {" 'if false {'; done
without merkle.Verify 'depth <= 20' 'len(path) == depth*32' 'Root(Leaf(value), index, path) == root'
broken merkle.Verify 'depth <= 20' 'depth < 20'
broken merkle.Verify 'len(path) == depth*32' 'len(path) <= depth*32'
broken merkle.Verify 'len(path) == depth*32' 'len(path) >= depth*32'
broken merkle.Verify 'Leaf(value)' 'Hash(sha256, value)'
broken merkle.Verify 'Leaf(value), index' 'Leaf(value), index^1'

# Polynomials. A last word or pair that is not complete also fails when it is read.
without polynomial.Eval 'x < field31.P' 'len(coeff) > 0' 'len(coeff) <= 64' 'len(coeff)%4 == 0' 'a < field31.P'
broken polynomial.Eval 'x < field31.P' 'x <= field31.P'
broken polynomial.Eval 'a < field31.P' 'a <= field31.P'
broken polynomial.Eval 'len(coeff) <= 64' 'len(coeff) < 64'
broken polynomial.Eval 'i := 0' 'i := 4'
broken polynomial.Eval 'i < len(coeff)' 'i < len(coeff)-4'
broken polynomial.Eval 'y*x + a' 'y + a*x'
broken polynomial.Eval '(y*x + a) % field31.P' 'y*x%field31.P + a'
# A coordinate xj is also an xi, so the check of xi would refuse it later.
without polynomial.Interpolate 'x < field31.P' 'n > 0' 'n <= 32' 'n%8 == 0' 'xi < field31.P' 'a < field31.P' 'xj < field31.P'
broken polynomial.Interpolate 'x < field31.P' 'x <= field31.P'
broken polynomial.Interpolate 'xi < field31.P' 'xi <= field31.P'
broken polynomial.Interpolate 'a < field31.P' 'a <= field31.P'
broken polynomial.Interpolate 'xj < field31.P' 'xj <= field31.P'
broken polynomial.Interpolate 'n <= 32' 'n < 32'
broken polynomial.Interpolate 'i := 0' 'i := 8'
broken polynomial.Interpolate 'j := 0' 'j := 8'
broken polynomial.Interpolate 'i != j' 'i < j'
broken polynomial.Interpolate 'points, i+4' 'points, i'
broken polynomial.Interpolate '(x + field31.P - xj)' '(xj + field31.P - x)'
broken polynomial.Interpolate '(xi + field31.P - xj)' '(xj + field31.P - xi)'
broken polynomial.Interpolate '(x + field31.P - xj)' '(x - xj)'
broken polynomial.Interpolate 'num*b + a*den' 'num + a*den'
broken polynomial.Interpolate 'num*b + a*den' 'num*b + a'
broken polynomial.Interpolate 'den * b' 'den'
broken polynomial.Interpolate 'field31.Div(num, den)' 'num'

# Owners. Both instructions fail for a key or signature of another width.
without pqauth.Pay44 'len(id) == 32' 'len(key) == 1312' 'len(sig) == 2420'
broken pqauth.Pay44 'return VerifyMLDSA(MLDSA44, id, sig, key, "CryptoLab/pay/v1")' 'return true'
broken pqauth.Pay44 'pay/v1' 'action/v1'
without pqauth.Pay65 'len(id) == 32' 'len(key) == 1952' 'len(sig) == 3309'
broken pqauth.Pay65 'return VerifyMLDSA(MLDSA65, id, sig, key, "CryptoLab/pay/v1")' 'return true'
broken pqauth.Pay65 'pay/v1' 'action/v1'
without pqauth.Hybrid 'len(edKey) == 32' 'len(edSig) == 64' 'Pay65(id, sig, key)' 'VerifyEd25519Bare("CryptoLab/pay/v1"+id, edSig, edKey)'
broken pqauth.Hybrid 'key) && Verify' 'key) || Verify'
broken pqauth.Hybrid '"CryptoLab/pay/v1"+id' 'id'
# Extract also fails for an index behind the last owner.
for check in 'len(indexed) == 1953' 'i < len(owners)/32' 'Extract(owners, 32*i, 32) == digest' 'Pay65(id, sig, key)'; do
  broken pqauth.Quorum65 "$check" true owner
done
broken pqauth.Quorum65 'i < len(owners)/32' 'i <= len(owners)/32' owner
broken pqauth.Quorum65 'ByteAt(indexed, 0)' '0*ByteAt(indexed, 0)' owner
broken pqauth.Quorum65 'Extract(indexed, 1, 1952)' 'Extract(indexed, 0, 1952)' owner
broken pqauth.Quorum65 '32*i' 'i' owner
# With more signatures than owners two are of the same one, so these fail in any case.
without pqauth.Quorum65 'len(owners)%32 == 0' 'm >= 1' 'm <= 3' 'm <= len(owners)/32' 'one != two' 'three != one' 'three != two' \
  'len(b)+len(sb)+len(c)+len(sc) == 0'
broken pqauth.Quorum65 'return len(c)+len(sc) == 0' 'return true'
broken pqauth.Quorum65 'len(b)+len(sb)' 'len(sb)'
broken pqauth.Quorum65 'len(sb)+len(c)' 'len(c)'
broken pqauth.Quorum65 'len(c)+len(sc) == 0' 'len(sc) == 0'
broken pqauth.Quorum65 '+len(sc) == 0' ' == 0'
broken pqauth.Quorum65 'return len(c)+len(sc) == 0' 'return len(sc) == 0'
broken pqauth.Quorum65 'return len(c)+len(sc) == 0' 'return len(c) == 0'
broken pqauth.Quorum65 'm <= len(owners)/32' 'm < len(owners)/32'
broken pqauth.Quorum65 'm == 1' 'm <= 2'
broken pqauth.Quorum65 'm == 2' 'm <= 3'
broken pqauth.Quorum65 'owners, c, sc)' 'owners, b, sb)'
without pqauth.Action65 'len(digest) == 32' 'len(key) == 1952' 'len(sig) == 3309'
broken pqauth.Action65 'return VerifyMLDSA(MLDSA65, payload, sig, key, "CryptoLab/action/v1")' 'return len(payload) > 0'
broken pqauth.Action65 'action/v1' 'pay/v1'
broken pqauth.Action65 'global.GenesisHash' 'ZeroBytes(32)'
broken pqauth.Action65 'Itob(appID)' 'ZeroBytes(8)'
broken pqauth.Action65 'AddressBytes(txn.Sender)' 'ZeroBytes(32)'
broken pqauth.Action65 'Itob(nonce)' 'ZeroBytes(8)'
broken pqauth.Action65 ' + digest' ''

# The erasure code. Interpolate also refuses more than four pairs.
without reedsolomon.Encode 'len(data) == 16' 'a < field31.P' 'b < field31.P' 'c < field31.P' 'd < field31.P'
for at in 0:4 4:8 8:12 12:0; do broken reedsolomon.Encode "(data, ${at%:*})" "(data, ${at#*:})"; done
broken reedsolomon.Encode 'field31.P - a' 'a'
broken reedsolomon.Encode 'field31.P - c' 'c'
broken reedsolomon.Encode 'return data + ' 'return '
broken reedsolomon.Encode '(x%field31.P)' '(x)' pack
broken reedsolomon.Encode '4, 4' '0, 4' pack
for term in 'u+4*b:u+5*b' '6*v:7*v' '4*d) + pack(4*u:3*d) + pack(4*u' 'pack(4*u:pack(5*u' '15*b:16*b' '20*v:21*v' '10*d:11*d' '10*u:11*u' '36*b:37*b' '45*v:46*v' '20*d:21*d' '20*u:21*u' '70*b:71*b' '84*v:85*v' '35*d:36*d'; do
  broken reedsolomon.Encode "${term%%:*}" "${term#*:}"
done
broken reedsolomon.Encode 'pack(u+' 'pack(2*u+'
without reedsolomon.Recover 'len(points) == 32' 'index >= 1' 'index <= 8'
broken reedsolomon.Recover 'Assert(x >= 1' 'Assert(true'
broken reedsolomon.Recover 'x <= 8, "symbol' 'true, "symbol'
broken reedsolomon.Recover 'index >= 1' 'index > 1'
broken reedsolomon.Recover 'index <= 8' 'index < 8'
broken reedsolomon.Recover 'Assert(x >= 1' 'Assert(x > 1'
broken reedsolomon.Recover 'x <= 8, "symbol' 'x < 8, "symbol'
broken reedsolomon.Recover 'i < 32' 'i < 24'
broken reedsolomon.Recover 'i := 0' 'i := 8'
broken reedsolomon.Recover '(points, index)' '(points, index-1)'

# Draws. For a bound of zero and a table without a whole entry the subtraction
# below zero fails too, and the read of a last entry that is not complete.
without sampler.Uniform 'len(draw) == 32' 'bound > 0'
broken sampler.Uniform 'x >= threshold' 'x >= 0*threshold'
broken sampler.Uniform 'x >= threshold' 'x > threshold'
broken sampler.Uniform '^bound + 1' '^bound'
broken sampler.Uniform 'i < 32' 'i < 24'
broken sampler.Uniform 'i := 0' 'i := 8'
broken sampler.Uniform 'return x % bound' 'return x'
broken sampler.Uniform '	return bound
' '	return 0
'
without sampler.Weighted 'n >= 8' 'n <= 128' 'n%8 == 0' 'end >= previous' 'previous <= x' 'x < end'
broken sampler.Weighted 'n <= 128' 'n < 128'
broken sampler.Weighted 'n >= 8' 'n > 8'
broken sampler.Weighted 'end >= previous' 'end > previous'
broken sampler.Weighted 'previous <= x' 'previous < x'
broken sampler.Weighted 'x < end' 'x <= end'
broken sampler.Weighted 'cumulative, n-8' 'cumulative, 0'
broken sampler.Weighted 'result := n / 8' 'result := n/8 - 1'
broken sampler.Weighted 'result = i / 8' 'result = i'
broken sampler.Weighted 'previous = end' 'previous = 0'

# Sorted sets
broken sortedset.Contains 'return merkle.Verify(root, depth, index, Itob(value), path)' 'return true'
broken sortedset.Contains 'depth, index, Itob' 'depth, index^1, Itob'
broken sortedset.Contains 'root, depth,' 'root, len(path)/32,'
broken sortedset.Contains 'Itob(value)' 'Itob(value+1)'
# merkle.Verify also refuses more than 20 levels. In Gap the last index needs a
# path that is longer than the check of the width allows.
without sortedset.Absent 'depth <= 20' 'index == 0' 'value < right' 'Contains(root, depth, 0, right, b)' 'index+1 == (1<<depth)' 'left < value' \
  'Contains(root, depth, index, left, a)' 'Contains(root, depth, index+1, right, b)'
inside='return left < value && value < right && Contains(root, depth, index, left, a)'
broken sortedset.Absent "$inside" "${inside/left < value/true}"
broken sortedset.Absent "$inside" "${inside/value < right/true}"
broken sortedset.Absent "$inside" "${inside/Contains*/true}"
broken sortedset.Absent "$inside" "${inside/left < value/left <= value}"
broken sortedset.Absent "$inside" "${inside/value < right/value <= right}"
broken sortedset.Absent 'value < right' 'value <= right'
broken sortedset.Absent 'left < value' 'left <= value'
broken sortedset.Absent 'index+1, right' 'index+2, right'
broken sortedset.Absent 'depth, 0, right' 'depth, 1, right'
broken sortedset.Absent 'index+1 == (1<<depth)' 'index+2 == (1<<depth)'
without sortedset.Gap 'depth >= 8' 'depth <= 20' 'depth%4 == 0' 'index < (1<<depth)-1' 'len(path) == (depth+k-1)*32' 'node == root'
broken sortedset.Gap 'depth >= 8' 'depth > 8'
broken sortedset.Gap 'depth <= 20' 'depth < 20'
broken sortedset.Gap 'index < (1<<depth)-1' 'index < (1<<depth)-2'
broken sortedset.Gap 'index < (1<<depth)-1' 'index < (1 << depth)'
broken sortedset.Gap 'value <= left || ' ''
broken sortedset.Gap ' || value >= right' ''
broken sortedset.Gap 'value <= left' 'value < left'
broken sortedset.Gap 'value >= right' 'value > right'
broken sortedset.Gap 'BitLen(index^(index+1)) - 1' 'BitLen(index^(index+1))'
broken sortedset.Gap 'len(path) == (depth+k-1)*32' 'len(path) >= (depth+k-1)*32'
broken sortedset.Gap 'Itob(left)' 'Itob(right)'
broken sortedset.Gap 'Itob(right)' 'Itob(left)'
broken sortedset.Gap 'range k' 'range k-1'
broken sortedset.Gap 'Extract(path, 64*j, 32)+a' 'a+Extract(path, 64*j, 32)'
broken sortedset.Gap 'b+Extract(path, 64*j+32, 32)' 'Extract(path, 64*j+32, 32)+b'
broken sortedset.Gap '64*j, 32' '64*j+32, 32'
broken sortedset.Gap '64*j+32, 32' '64*j, 32'
broken sortedset.Gap 'FromHex("00000005")+Extract' 'FromHex("00000004")+Extract'
broken sortedset.Gap 'FromHex("00000005")+b' 'FromHex("00000004")+b'
broken sortedset.Gap 'FromHex("00000005")+a+b' 'FromHex("00000004")+a+b'
broken sortedset.Gap '+a+b' '+b+a'
broken sortedset.Gap 'j := k + 1' 'j := k + 2'
broken sortedset.Gap 'j < depth' 'j < depth-1'
broken sortedset.Gap '(j+k-1)*32' '(j+k)*32'
broken sortedset.Gap '(j+k-1)*32' '(j-1)*32'
broken sortedset.Gap 'GetBit(index, j) == 0' 'GetBit(index, j) == 1'
broken sortedset.Gap 'GetBit(index, j)' 'GetBit(index, j-1)'
broken sortedset.Gap 'FromHex("00000005")+node' 'FromHex("00000004")+node'
broken sortedset.Gap 'FromHex("00000005")+sibling' 'FromHex("00000004")+sibling'

# The log. The end of a loop at last == 0 only saves cost: from there on no
# branch changes anything, so a copy without it would behave the same. For an
# oldSize of zero the subtraction fails too.
without transparency.Includes 'len(root) == 32' 'index < size' 'size <= MaxSize' 'len(entry) <= 1024' 'len(path)%32 == 0' 'len(path) <= 640' 'pos == len(path)' 'h == root'
broken transparency.Includes 'index < size' 'index <= size'
broken transparency.Includes 'size <= MaxSize' 'size < MaxSize'
broken transparency.Includes 'len(entry) <= 1024' 'len(entry) < 1024'
broken transparency.Includes 'len(path) <= 640' 'len(path) < 640'
broken transparency.Includes 'FromHex("00")+' ''
broken transparency.Includes '"00"' '"01"'
broken transparency.Includes 'size - 1' 'size'
broken transparency.Includes 'range 20' 'range 19'
broken transparency.Includes 'i%2 == 1' 'i%2 == 0'
broken transparency.Includes 'i < last' 'i <= last'
broken transparency.Includes 'i < last' true
broken transparency.Includes 'node(Extract(path, pos, 32), h)' 'node(h, Extract(path, pos, 32))'
broken transparency.Includes 'node(h, Extract(path, pos, 32))' 'node(Extract(path, pos, 32), h)'
broken transparency.Includes 'pos += 32' ''
broken transparency.Includes 'Extract(path, pos, 32))
			pos += 32' 'Extract(path, pos, 32))'
broken transparency.Includes 'i /= 2' ''
broken transparency.Includes 'last /= 2' ''
broken transparency.Includes '"01"' '"00"' node
broken transparency.Includes '+a+b' '+b+a' node
without transparency.Consistent 'len(oldRoot) == 32' 'len(newRoot) == 32' 'oldSize > 0' 'oldSize <= newSize' 'newSize <= MaxSize' 'len(path)%32 == 0' 'len(path) <= 672' \
  'len(path) == 0' 'oldRoot == newRoot' 'pos == len(path)' 'a == oldRoot' 'b == newRoot'
broken transparency.Consistent 'newSize <= MaxSize' 'newSize < MaxSize'
broken transparency.Consistent 'len(path) <= 672' 'len(path) < 672'
broken transparency.Consistent 'oldSize == newSize' 'false'
broken transparency.Consistent 'oldSize - 1' 'oldSize'
broken transparency.Consistent 'newSize - 1' 'newSize'
broken transparency.Consistent 'i%2 == 0' 'i%2 == 1'
broken transparency.Consistent 'range 20' 'range 1'
broken transparency.Consistent 'i /= 2' ''
broken transparency.Consistent 'last /= 2' ''
broken transparency.Consistent 'range 20 {
		if last' 'range 19 {
		if last'
broken transparency.Consistent 'i /= 2
		last /= 2
	}
	return' 'last /= 2
	}
	return'
broken transparency.Consistent 'last /= 2
	}
	return' '}
	return'
broken transparency.Consistent 'if i != 0' 'if true'
broken transparency.Consistent 'if i != 0' 'if false'
broken transparency.Consistent 'pos = 32' 'pos = 0'
broken transparency.Consistent 'b := a' 'b := oldRoot'
broken transparency.Consistent 'i%2 == 1 {' 'i%2 == 0 {'
broken transparency.Consistent 'i < last' 'i <= last'
broken transparency.Consistent 'i < last' true
broken transparency.Consistent 'a = node(left, a)' ''
broken transparency.Consistent 'a = node(left, a)' 'a = node(a, left)'
broken transparency.Consistent 'b = node(left, b)' 'b = node(b, left)'
broken transparency.Consistent 'b = node(b, Extract(path, pos, 32))' 'b = node(Extract(path, pos, 32), b)'
broken transparency.Consistent 'left := Extract(path, pos, 32)
			pos += 32' 'left := Extract(path, pos, 32)'
broken transparency.Consistent 'b = node(b, Extract(path, pos, 32))
			pos += 32' 'b = node(b, Extract(path, pos, 32))'

suite=ledger
# shellcheck source=copies.sh
source ./copies.sh
