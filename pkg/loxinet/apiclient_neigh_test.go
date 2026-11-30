package loxinet

import (
	"fmt"
	"net"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

func TestNetNeighGetConcurrentAddDel(t *testing.T) {
	oldZone, oldDP := mh.zr, mh.dp
	zone := &Zone{Name: RootZone}
	zone.Ports = PortInit()
	zone.L2 = L2Init(zone)
	zone.Nh = NeighInit(zone)
	zone.Rt = RtInit(zone)
	zone.Rules = &RuleH{}
	port := &Port{Name: "lo", SInfo: PortSwInfo{OsID: 1}}
	zone.Ports.portOmap[1] = port
	mh.zr = zone
	dp := &DpH{ToDpCh: make(chan interface{}, 1024)}
	mh.dp = dp
	drained := make(chan struct{})
	go func() {
		for range dp.ToDpCh {
		}
		close(drained)
	}()
	t.Cleanup(func() {
		mh.zr, mh.dp = oldZone, oldDP
		close(dp.ToDpCh)
		<-drained
	})

	for i := 0; i < 200; i++ {
		ip := net.IPv4(198, 18, byte(i/256), byte(i%256))
		zone.Nh.NeighMap[NeighKey{ip.String(), RootZone, 1}] = &Neigh{
			Addr: ip, Attr: NeighAttr{HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}, OifPort: port,
		}
	}
	if got := len(zone.Nh.NeighMap); got != 200 {
		t.Fatalf("initial NeighMap size = %d, want 200", got)
	}

	api := NetAPIInit(false)
	start := make(chan struct{})
	type result struct {
		count int
		err   error
	}
	writerDone := make(chan result, 1)
	readerDone := make(chan result, 1)
	deadline := time.Now().Add(2 * time.Second)
	go func() {
		<-start
		count := 0
		for i := 200; time.Now().Before(deadline); i++ {
			ip := net.IPv4(198, 18, byte(i/256), byte(i%256))
			nm := &cmn.NeighMod{IP: ip, LinkIndex: 1, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
			if _, err := api.NetNeighAdd(nm); err != nil {
				writerDone <- result{count, err}
				return
			}
			if _, err := api.NetNeighDel(nm); err != nil {
				writerDone <- result{count, err}
				return
			}
			count++
			if i == 399 {
				i = 199
			}
		}
		writerDone <- result{count, nil}
	}()
	go func() {
		<-start
		count := 0
		for time.Now().Before(deadline) {
			entries, err := api.NetNeighGet()
			if err != nil {
				readerDone <- result{count, err}
				return
			}
			if len(entries) < 200 {
				readerDone <- result{count, fmt.Errorf("neighbour listing size = %d, want at least 200", len(entries))}
				return
			}
			count++
		}
		readerDone <- result{count, nil}
	}()
	close(start)
	writer := <-writerDone
	reader := <-readerDone
	if writer.err != nil {
		t.Fatalf("NetNeighAdd/Del: %v", writer.err)
	}
	if reader.err != nil {
		t.Fatalf("NetNeighGet: %v", reader.err)
	}
	if writer.count == 0 || reader.count == 0 || time.Now().Before(deadline) {
		t.Fatalf("insufficient concurrency: add/del pairs=%d listings=%d", writer.count, reader.count)
	}
	t.Logf("add/del pairs=%d, successful listings=%d, duration>=2s", writer.count, reader.count)
}
