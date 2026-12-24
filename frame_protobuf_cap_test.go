package connect

import (
	"testing"

	"github.com/urnetwork/connect/protocol"
)

func TestDecodePackCapsFrameCount(t *testing.T) {
	const packFrameCap = maxDecodePackFrames

	build := func(frameCount int, contract bool) []byte {
		frames := make([]*protocol.Frame, frameCount)
		for i := range frames {
			frames[i] = &protocol.Frame{}
		}
		pack := &protocol.Pack{
			MessageId:      NewId().Bytes(),
			SequenceNumber: 7,
			Frames:         frames,
		}
		if contract {
			pack.ContractFrame = &protocol.Frame{
				MessageType:  protocol.MessageType_TransferContract,
				MessageBytes: []byte{1, 2, 3},
			}
		}
		wire, err := ProtoMarshal(&protocol.TransferFrame{Pack: pack})
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}

	atCapWire := build(packFrameCap, true)
	defer MessagePoolReturn(atCapWire)
	var tf protocol.TransferFrame
	if !unmarshalTransferFrame(atCapWire, &tf, false) {
		t.Fatalf("decode rejected a pack with %d frames", packFrameCap)
	}
	if tf.Pack == nil || len(tf.Pack.Frames) != packFrameCap || tf.Pack.ContractFrame == nil {
		t.Fatalf("decoded pack = %+v, want %d frames and a contract frame", tf.Pack, packFrameCap)
	}

	overCapWire := build(packFrameCap+1, false)
	defer MessagePoolReturn(overCapWire)
	tf = protocol.TransferFrame{}
	if unmarshalTransferFrame(overCapWire, &tf, false) {
		t.Fatalf("decode accepted a pack with %d frames, cap is %d",
			packFrameCap+1, packFrameCap)
	}
}
