package connect

import (
	"testing"
)

func TestP2PSourceMismatchCloseDrainsRejected(t *testing.T) {
	client := &Client{}
	sequence := &ReceiveSequence{cancel: func() {}, packs: make(chan *ReceivePack, 4)}
	for i := 0; i < 2; i++ {
		pack := &ReceivePack{}
		newP2PSourceMismatch(client, p2pSourceModeCount).bindPack(pack)
		sequence.packs <- pack
	}
	decoded := newP2PSourceMismatch(client, p2pSourceModeCount)
	pack := &ReceivePack{}
	decoded.bindPack(pack)
	decoded.decoded()
	sequence.packs <- pack
	sequence.packs <- &ReceivePack{}

	sequence.Close()
	stats := client.ReceiveStats()
	if stats.SourceMismatchRejectedCount != 2 || stats.SourceMismatchDecodedCount != 1 ||
		stats.SourceMismatchDroppedCount != 0 || stats.SourceMismatchCount != 3 {
		t.Fatalf("unexpected outcomes after draining: %+v", stats)
	}
}
