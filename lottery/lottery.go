// Package lottery checks indexed SHA-256 chain openings against past block
// seeds. Reserve global=4,0 local=1,2. See docs/LOTTERY.md for the wire
// format, disclosure rules and limits of this experimental construction.
// Experimental and not audited.
//
//tealgo:package
package lottery

import "github.com/AlgoNode/tealgo-cryptolab/chaintree"

const MaxGap uint64 = 16
const Lead uint64 = 16

var first = Global[uint64]("lot.first")
var count = Global[uint64]("lot.count")
var numerator = Global[uint64]("lot.num")
var denominator = Global[uint64]("lot.den")
var head = Local[bytes]("lot.head")
var anchor = Local[bytes]("lot.anchor")
var last = Local[uint64]("lot.last")

// Configure fixes the schedule and odds for every player. Slots start at 1.
func Configure(firstRound, slots, num, den uint64) {
	Assert(!first.Exists(), "already configured")
	Assert(den > 0 && num <= den, "invalid probability")
	Assert(firstRound > global.Round+Lead, "insufficient lead")
	Assert(slots > 0 && slots <= 1<<64-1-firstRound, "invalid slot count")
	first = firstRound
	count = slots
	numerator = num
	denominator = den
}

// Join records a fresh chain head for the sender during opt-in.
func Join(commitment [32]byte) {
	Assert(global.Round <= first-Lead, "registration closed")
	who := txn.Sender
	Assert(!head.Exists(who), "already registered")
	head[who] = Encode(commitment)
	anchor[who] = Encode(commitment)
	last[who] = 0
}

// Wins compares score / 2^64 with num / den without truncating the product.
func Wins(score, num, den uint64) bool {
	Assert(den > 0 && num <= den, "invalid probability")
	high, _ := MulWide(score, den)
	return high < num
}

// advance only accepts strictly newer openings after their scheduled round.
// Checkpoints change on both wins and losses. A failed call rolls them back.
func advance(slot uint64, link bytes) uint64 {
	who := txn.Sender
	Assert(OptedIn(who, app.ID) && head.Exists(who), "not registered")
	previous := last[who]
	Assert(slot > previous && slot <= count, "invalid or spent slot")
	gap := slot - previous
	Assert(gap <= MaxGap, "checkpoint required")
	round := first + (slot - 1)
	Assert(round < txn.FirstValid, "too early")
	x := link
	for range gap {
		x = Hash(sha256, x)
	}
	Assert(x == anchor[who], "bad opening")
	anchor[who] = link
	last[who] = slot
	return round
}

// Forfeit advances past missed draws without needing a historical block.
// The sender gives up every slot through and including slot.
func Forfeit(slot uint64, proof [32]byte) {
	_ = advance(slot, Encode(proof))
}

// Reveal consumes a valid opening and returns the outcome for this slot.
// Earlier skipped slots are forfeited. Always use the original head in the
// draw so a different checkpoint history cannot change the result.
func Reveal(slot uint64, proof [32]byte) bool {
	link := Encode(proof)
	return outcome(slot, link, advance(slot, link))
}

// RevealTree uses the same schedule and odds with a registered chain-tree
// root. Expose only one opening scheme per app. Gaps need no intermediate
// checkpoints because each branch authenticates directly to the root.
func RevealTree(slot uint64, proof [32]byte, path bytes) bool {
	who := txn.Sender
	Assert(OptedIn(who, app.ID) && head.Exists(who), "not registered")
	Assert(slot > last[who] && slot <= count, "invalid or spent slot")
	round := first + (slot - 1)
	Assert(round < txn.FirstValid, "too early")
	link := Encode(proof)
	Assert(chaintree.Verify(head[who], slot, link, path), "bad opening")
	last[who] = slot
	return outcome(slot, link, round)
}

func outcome(slot uint64, link bytes, round uint64) bool {
	seed := Block(round, BlkSeed)
	who := txn.Sender
	draw := Hash(sha256, "TealGo/lottery/v1"+global.GenesisHash+
		Itob(app.ID)+AddressBytes(who)+head[who]+
		Itob(slot)+Itob(round)+seed+link)
	return Wins(ExtractUint64(draw, 0), numerator, denominator)
}
