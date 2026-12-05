package reconcile

import (
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// A VM as reported by vCenter, Checkmk and a Wazuh agent.
var (
	vc = connector.Record{ExternalID: "vm-101", Type: "vm", Name: "web01", Hostname: "web01.corp.example",
		BIOSUUID:   "421a3b4c-5d6e-7f80-91a2-b3c4d5e6f708",
		Interfaces: []connector.Interface{{Name: "Network adapter 1", MAC: "00:50:56:9a:01:02", IPs: []string{"10.10.20.15"}}}}
	cmk = connector.Record{ExternalID: "web01", Type: "server", Name: "web01", IPs: []string{"10.10.20.15"}}
	wz  = connector.Record{ExternalID: "003", Type: "server", Name: "web01", Hostname: "web01",
		Serial:     "VMware-42 1a 3b 4c 5d 6e 7f 80-91 a2 b3 c4 d5 e6 f7 08",
		Interfaces: []connector.Interface{{Name: "ens192", MAC: "00:50:56:9A:01:02", IPs: []string{"10.10.20.15/24"}}, {Name: "docker0", MAC: "02:42:ac:11:00:01"}}}
)

func TestVMwareSerialMatchesBIOSUUID(t *testing.T) {
	r := Compare(FromRecord(vc, "c-vc"), FromRecord(wz, "c-wz"))
	if r.Decision != Auto {
		t.Fatalf("expected auto merge, got %+v", r)
	}
	if !contains(r.Reasons, ReasonSerial) || !contains(r.Reasons, ReasonMAC) {
		t.Fatalf("expected serial+mac reasons, got %v", r.Reasons)
	}
}

func TestHostnameAndIPAutoMerge(t *testing.T) {
	r := Compare(FromRecord(cmk, "c-cmk"), FromRecord(vc, "c-vc"))
	if r.Decision != Auto {
		t.Fatalf("hostname+ip should auto merge, got %+v", r)
	}
}

func TestHostnameOnlySuggests(t *testing.T) {
	a := connector.Record{Name: "db01"}
	b := connector.Record{Name: "DB01.corp.example"}
	if r := Compare(FromRecord(a, "x"), FromRecord(b, "y")); r.Decision != Suggest {
		t.Fatalf("hostname only must suggest, got %+v", r)
	}
}

func TestSerialConflictNeverAutoMerges(t *testing.T) {
	a := connector.Record{Name: "fw01", Serial: "FGT60F0000001", IPs: []string{"10.0.0.1"}, FQDN: "fw01.corp.example"}
	b := connector.Record{Name: "fw01", Serial: "FGT60F0000002", IPs: []string{"10.0.0.1"}, FQDN: "fw01.corp.example"}
	r := Compare(FromRecord(a, "x"), FromRecord(b, "y"))
	if r.Decision != Suggest || !r.Conflict {
		t.Fatalf("serial conflict must only suggest, got %+v", r)
	}
}

func TestSameSourceCapsAtSuggest(t *testing.T) {
	a := connector.Record{Name: "tmpl", FQDN: "tmpl.corp.example"}
	r := Compare(FromRecord(a, "same"), FromRecord(a, "same"))
	if r.Decision != Suggest {
		t.Fatalf("two records of one source must not auto merge, got %+v", r)
	}
}

func TestJunkSerialsIgnored(t *testing.T) {
	for _, s := range []string{"To be filled by O.E.M.", "Not Specified", "0", "None", "00000000"} {
		if k := NormalizeSerial(s); len(k) != 0 {
			t.Errorf("%q should be ignored, got %v", s, k)
		}
	}
}

func TestDockerMACIgnored(t *testing.T) {
	id := FromRecord(wz, "")
	if len(id.MACs) != 1 || id.MACs[0] != "00:50:56:9a:01:02" {
		t.Fatalf("unexpected MACs %v", id.MACs)
	}
}

func TestProjectPriorities(t *testing.T) {
	recs := []SourcedRecord{{"checkmk", cmk}, {"wazuh", connector.Record{OS: "Ubuntu", OSVersion: "24.04", Hostname: "web01"}}, {"vcenter", connector.Record{OS: "Other Linux", Hostname: "web01.corp.example", Type: "vm"}}}
	out := Project(recs, DefaultPriorities, []string{"name"}, map[string]string{"name": "Webserver", "owner": "team-web"})
	if out["name"] != "Webserver" {
		t.Error("locked field overwritten")
	}
	if out["os"] != "Ubuntu" || out["hostname"] != "web01.corp.example" || out["type"] != "vm" {
		t.Errorf("priority wrong: %v", out)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// An application named like a host must never be matched with it.
func TestLogicalNeverMatchesMachines(t *testing.T) {
	app := FromRecord(connector.Record{Type: "application", Name: "shop"}, "a")
	vm := FromRecord(connector.Record{Type: "vm", Name: "shop", Hostname: "shop", IPs: []string{"10.0.0.5"}}, "b")
	if r := Compare(app, vm); r.Decision != None {
		t.Fatalf("app vs vm: %+v", r)
	}
	manual := FromRecord(connector.Record{Type: "application", Name: "Shop"}, "")
	if r := Compare(app, manual); r.Decision != Suggest {
		t.Fatalf("app vs manual app: %+v", r)
	}
}
